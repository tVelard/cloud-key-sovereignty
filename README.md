# Cloud key sovereignty: KMS, HSM, BYOK, HYOE

Four ways to manage an encryption key in the cloud, from “the provider holds everything” to “the key never leaves my machine”. Runs entirely locally on LocalStack (emulated AWS) and SoftHSM.

Télécom Paris, course 5CS07 *Data security in the cloud*, labs 1–4. Author: Thomas Velard. Answers to the lab questions (in French): [REPONSES.md](REPONSES.md).

## Overview

| Lab | Model | Who holds the master key |
|---|---|---|
| 1 | **KMS**: envelope encryption, rotation, aliases | the cloud (AWS KMS) |
| 2 | **HSM**: keys inside a hardware module, via PKCS#11 | the HSM (SoftHSM) |
| 3 | **BYOK**: key generated locally, then imported into KMS | me, with a copy entrusted to the cloud |
| 4 | **HYOE**: S3 client-side encryption | me only |

```mermaid
flowchart LR
    subgraph tp["tp container (Python, Go, SoftHSM)"]
        T1["Lab 1 tp1_kms.py"]
        T2["Lab 2 tp2_hsm.sh/.py"]
        T3["Lab 3 tp3_byok.py"]
        T4["Lab 4 tp4_hyoe (Go)"]
        HSM[("SoftHSM<br/>PKCS#11 token")]
    end
    subgraph ls["LocalStack (emulated AWS)"]
        KMS["KMS<br/>CMKs / imported keys"]
        S3[("S3<br/>buckets")]
    end
    T1 -->|"GenerateDataKey<br/>CMK → DEK"| KMS
    T1 -->|"AES-encrypted file"| S3
    T2 --> HSM
    T3 -->|"local AES key wrapped with RSA-OAEP<br/>+ ImportKeyMaterial"| KMS
    T3 --> S3
    T4 -->|"data already encrypted,<br/>key never sent"| S3
```

Envelope encryption (lab 1): KMS returns a data key (DEK) both in plaintext and encrypted under the CMK. The file is encrypted locally with the plaintext DEK, and only the encrypted DEK is kept.

## Repository layout

```
docker-compose.yml   LocalStack (S3 + KMS) + "tp" container (Python, SoftHSM, Go)
Dockerfile           "tp" image (SoftHSM 2.6.1 built from source)
run_all.sh           runs the labs inside the container
.env.example         LocalStack auth token to fill in (copy to .env)
src/
  crypto_aes.py      AES-CBC helper (lab 1 appendix)
  tp1_kms.py         lab 1 - KMS (boto3 clients shared with lab 3)
  tp2_hsm.sh/.py     lab 2 - HSM (softhsm2-util, then PKCS#11)
  tp3_byok.py        lab 3 - BYOK (reuses lab 1)
  tp4_hyoe/          lab 4 - HYOE (Go, Amazon S3 Encryption Client v3)
output/              files produced by the labs (git-ignored)
```

## Running

Requires Docker Compose v2 and a [LocalStack auth token](https://app.localstack.cloud/workspace/auth-tokens).

```bash
cp .env.example .env              # then paste your token
./run_all.sh                      # starts the stack and runs labs 1 to 4; ./run_all.sh 3 for a single lab
docker compose down
```

Scripts are re-runnable: fresh keys on every run, SoftHSM token deleted at the end of lab 2. AWS credentials are the dummy `test` values, no real AWS resource is used.
