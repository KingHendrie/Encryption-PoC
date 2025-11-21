"""PoC: Envelope encryption + role KEKs + policy-driven decryption demo

This script demonstrates a pragmatic PoC for:
- Envelope encryption of a credential payload (AES-GCM)
- CEK (content-encryption key) encrypted for multiple role public keys (KEKs)
- Simple PDP/PEP policy enforcement for permitting decryption
- Anchoring (SHA-256) of ciphertext and audit entries
- Simulated revocation by removing an encrypted CEK for a role

Files produced under workspace "outputs/poc/":
- keys/*.pem (RSA keys for issuer and roles)
- credential_cipher.bin (AES-GCM ciphertext)
- credential_meta.json (nonce, tag, filenames)
- cek_encrypted_{role}.bin (CEK encrypted to each role)
- anchors.json (anchors and audit log list)

Run: python scripts/poc/poc_demo.py

"""
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes as primitives_hashes
from cryptography.hazmat.primitives import keywrap
from cryptography.hazmat.backends import default_backend
import os, json, pathlib, time

ROOT = pathlib.Path.cwd()
POC_DIR = ROOT / 'outputs' / 'poc'
KEYS_DIR = POC_DIR / 'keys'
POC_DIR.mkdir(parents=True, exist_ok=True)
KEYS_DIR.mkdir(parents=True, exist_ok=True)

ROLES = ['issuer','hr','auditor','regulator']
POLICY = {
    # role -> allowed to decrypt
    'hr': True,
    'auditor': True,
    'regulator': True,
}

# Utility: write RSA keys
def gen_rsa_keypair(name, bits=2048):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits, backend=default_backend())
    pub = priv.public_key()
    priv_pem = priv.private_bytes(encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption())
    pub_pem = pub.public_bytes(encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    (KEYS_DIR / f'{name}_priv.pem').write_bytes(priv_pem)
    (KEYS_DIR / f'{name}_pub.pem').write_bytes(pub_pem)
    return priv, pub

# Load public key
def load_pub(path):
    return serialization.load_pem_public_key(path.read_bytes(), backend=default_backend())

# Load private key
def load_priv(path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None, backend=default_backend())

# Anchor helper (sha256)
def sha256_hex(b):
    digest = primitives_hashes.Hash(primitives_hashes.SHA256(), backend=default_backend())
    digest.update(b)
    return digest.finalize().hex()

# Save anchor / audit
def append_anchor(record):
    anchors_file = POC_DIR / 'anchors.json'
    if anchors_file.exists():
        data = json.loads(anchors_file.read_text(encoding='utf-8'))
    else:
        data = {'anchors':[], 'audit':[]}
    if 'type' in record and record['type']=='anchor':
        data['anchors'].append(record)
    else:
        data['audit'].append(record)
    anchors_file.write_text(json.dumps(data, indent=2), encoding='utf-8')

# Step 1: generate keys for roles
print('Generating RSA keys for roles...')
keypairs = {}
for r in ROLES:
    priv_path = KEYS_DIR / f'{r}_priv.pem'
    pub_path = KEYS_DIR / f'{r}_pub.pem'
    if not priv_path.exists():
        priv, pub = gen_rsa_keypair(r)
    keypairs[r] = {'priv': str(priv_path), 'pub': str(pub_path)}
print('Keys stored in:', KEYS_DIR)

# Step 2: create sample credential payload
credential = {
    'employeeId': 'E-12345',
    'name': 'Alice Example',
    'employer': 'ACME Ltd',
    'role': 'Senior Engineer',
    'startDate': '2018-06-01',
    'endDate': '2022-02-28'
}
plaintext = json.dumps(credential, separators=(',',':')).encode('utf-8')

# Step 3: CEK generation and envelope encryption
print('Encrypting credential with AES-GCM (envelope encryption)...')
CEK = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(CEK)
nonce = os.urandom(12)
ciphertext = aesgcm.encrypt(nonce, plaintext, None)

cipher_file = POC_DIR / 'credential_cipher.bin'
cipher_file.write_bytes(ciphertext)
meta = {'nonce': nonce.hex(), 'cipherlen': len(ciphertext)}
(POC_DIR / 'credential_meta.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')

# Anchor the ciphertext (so anchor is non-identifying)
anchor_hash = sha256_hex(ciphertext)
append_anchor({'type':'anchor','id':anchor_hash,'file':str(cipher_file.name),'time':time.time()})
print('Anchored ciphertext hash:', anchor_hash)

# Step 4: encrypt CEK for each role using role public keys (KEKs)
print('Encrypting CEK for each role (creating role KEKs)...')
for r in ['hr','auditor','regulator']:
    pub = load_pub(pathlib.Path(KEYS_DIR)/f'{r}_pub.pem')
    cek_encrypted = pub.encrypt(CEK, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    (POC_DIR / f'cek_encrypted_{r}.bin').write_bytes(cek_encrypted)
print('CEK encrypted for roles: hr, auditor, regulator')

# Also encrypt CEK under issuer public key to simulate issuer custody
issuer_pub = load_pub(pathlib.Path(KEYS_DIR)/'issuer_pub.pem')
cek_enc_issuer = issuer_pub.encrypt(CEK, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
(POC_DIR / 'cek_encrypted_issuer.bin').write_bytes(cek_enc_issuer)

# Step 5: simulate verification flow with PDP/PEP enforcement

def verify_as(role):
    print('\n=== Verification attempt by role:', role, '===')
    # PDP check
    allowed = POLICY.get(role, False)
    if not allowed:
        print('PDP: Access denied for role', role)
        append_anchor({'type':'audit','action':'access_denied','role':role,'time':time.time()})
        return
    # PEP: load role private key and decrypt CEK
    priv = load_priv(pathlib.Path(KEYS_DIR)/f'{role}_priv.pem')
    cek_enc_path = POC_DIR / f'cek_encrypted_{role}.bin'
    if not cek_enc_path.exists():
        print('No CEK encrypted for role (maybe revoked)')
        append_anchor({'type':'audit','action':'access_denied_no_cek','role':role,'time':time.time()})
        return
    cek_enc = cek_enc_path.read_bytes()
    try:
        cek = priv.decrypt(cek_enc, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    except Exception as e:
        print('CEK decryption failed:', str(e))
        append_anchor({'type':'audit','action':'cek_decrypt_failed','role':role,'time':time.time()})
        return
    # decrypt payload
    try:
        aesgcm = AESGCM(cek)
        nonce = bytes.fromhex(json.loads((POC_DIR/'credential_meta.json').read_text())['nonce'])
        plain = aesgcm.decrypt(nonce, (POC_DIR/'credential_cipher.bin').read_bytes(), None)
        print('Decrypted payload for role', role, ':')
        print(plain.decode('utf-8'))
        # audit
        entry = {'type':'audit','action':'access_granted','role':role,'time':time.time(),'anchor':anchor_hash}
        append_anchor(entry)
        print('Audit logged (anchored).')
    except Exception as e:
        print('Payload decryption failed:', str(e))
        append_anchor({'type':'audit','action':'payload_decrypt_failed','role':role,'time':time.time()})

# Demonstrate: hr verifies (allowed)
verify_as('hr')

# Demonstrate: auditor verifies (allowed)
verify_as('auditor')

# Demonstrate: regulator verifies (allowed)
verify_as('regulator')

# Demonstrate: role without CEK (simulate revocation)
print('\nSimulating revocation for auditor: remove cek_encrypted_auditor.bin')
(POC_DIR / 'cek_encrypted_auditor.bin').unlink()
verify_as('auditor')

print('\nPoC complete. Check outputs in', POC_DIR)
