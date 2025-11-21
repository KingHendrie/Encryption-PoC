PoC: envelope encryption, role key wrapping and policy-driven decryption

Overview

This repository contains a compact proof‑of‑concept (PoC) that illustrates core patterns described in the accompanying thesis: symmetric envelope encryption of credential payloads, per‑role protection of content encryption keys (KEKs), a policy decision/enforcement model for access control, and a simple anchoring/auditing simulation. The materials are intended for educational and research use and are provided without warranty. The README below is written for public distribution: it omits organisation‑specific paths and sensitive example anchors.

What the PoC demonstrates

- Envelope encryption: protect credential payloads with a symmetric content encryption key (AES‑GCM). 
- Per‑role key wrapping: the CEK is wrapped/encrypted for multiple roles so different actors can be authorised to decrypt. In production, KEKs should be held in HSMs or MPC services rather than as files.
- PDP/PEP flow: a simple Policy Decision Point (PDP) determines whether a requester is permitted; the Policy Enforcement Point (PEP) performs unwrap/decrypt when authorised.
- Anchoring & auditing (simulation): the PoC records a digest of the ciphertext and appends audit entries to a local JSON file to simulate on‑chain anchoring and tamper‑evident audit trails.
- Revocation simulation: the PoC demonstrates revocation by removing a role's wrapped CEK, so subsequent decrypt attempts for that role fail.

Prerequisites

- Python 3.8+ installed.
- A virtual environment is recommended. Create and activate one using the appropriate commands for your OS, for example:

```bash
python -m venv venv
# On Windows (bash):
source venv/Scripts/activate
# On macOS / Linux:
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the PoC

From the repository root run:

```bash
python scripts/poc/poc_demo.py
```

Expected outputs

The script writes demonstration artifacts to `outputs/poc/` (local simulation). Typical files created include:

- `outputs/poc/keys/` — generated RSA key pairs used for the demo (for research only).
- `outputs/poc/credential_cipher.bin` — AES‑GCM ciphertext of the sample credential.
- `outputs/poc/credential_meta.json` — metadata required for decryption (nonce, tag, etc.).
- `outputs/poc/cek_encrypted_{role}.bin` — CEK wrapped for each role in the demo.
- `outputs/poc/anchors.json` — local audit/anchor log used to simulate anchored events.

Security and public distribution notes

- This PoC is intentionally simple and uses file‑based RSA keys to make the flow easy to inspect. Do not use these files or the demo configuration in production.
- Before any real deployment, replace file‑based KEKs with a secure custody solution (HSM, cloud KMS with HSM, or MPC) and instrument multi‑party approval for sensitive operations.
- For richer delegation semantics consider Proxy Re‑Encryption (PRE) or Attribute‑Based Encryption (ABE); the PoC comments note possible libraries and directions for further work.

Suggested next steps (research/production)

- Swap RSA wrapping for a PRE library to experiment with delegated re‑encryption semantics.
- Integrate HSM or cloud KMS APIs to demonstrate secure KEK custody and policy‑bound key release.
- Extend the audit simulation to emit real blockchain anchors on a permissioned testnet if you need to demonstrate on‑chain anchoring.

License & redistribution

This README and the PoC code are provided for research and educational purposes. If you intend to publish the code under a public domain or permissive license, consider adding a `LICENSE` file (for example CC0 or an MIT-style license) to the repository and removing any organisation‑specific data before distribution. Use the code at your own risk; no warranty is provided.

Acknowledgements

The PoC implements simplified patterns discussed in the accompanying thesis materials and is designed as a learning aid. Contributions, improvements and pull requests are welcome when the repository is prepared for public release.
