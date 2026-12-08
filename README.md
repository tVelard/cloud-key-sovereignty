# 5CS07 Sécurité des données dans le cloud - TP 1 à 4 (KMS, HSM, BYOK, HYOE)

Thomas Velard

Réponses aux questions : [REPONSES.md](REPONSES.md).

## Vue d'ensemble

Quatre façons de gérer une clé de chiffrement dans le cloud, de « le fournisseur garde tout » à « la clé ne quitte jamais ma machine » :

| TP | Modèle | Qui détient la clé maîtresse |
|---|---|---|
| 1 | **KMS** : chiffrement d'enveloppe, rotation, alias | le cloud (AWS KMS) |
| 2 | **HSM** : clés dans un module matériel via PKCS#11 | le HSM (SoftHSM) |
| 3 | **BYOK** : clé générée localement puis importée dans KMS | moi, copie confiée au cloud |
| 4 | **HYOE** : chiffrement côté client S3 | moi seul |

```mermaid
flowchart LR
    subgraph tp["Conteneur tp (Python, Go, SoftHSM)"]
        T1["TP1 tp1_kms.py"]
        T2["TP2 tp2_hsm.sh/.py"]
        T3["TP3 tp3_byok.py"]
        T4["TP4 tp4_hyoe (Go)"]
        HSM[("SoftHSM<br/>token PKCS#11")]
    end
    subgraph ls["LocalStack (AWS émulé)"]
        KMS["KMS<br/>CMK / clés importées"]
        S3[("S3<br/>buckets")]
    end
    T1 -->|"GenerateDataKey<br/>CMK → DEK"| KMS
    T1 -->|"fichier chiffré AES"| S3
    T2 --> HSM
    T3 -->|"clé AES locale chiffrée RSA-OAEP<br/>+ ImportKeyMaterial"| KMS
    T3 --> S3
    T4 -->|"données déjà chiffrées,<br/>clé jamais envoyée"| S3
```

Chiffrement d'enveloppe (TP1) : KMS fournit une clé de données (DEK) en clair et chiffrée par la CMK ; le fichier est chiffré localement avec la DEK en clair, puis seule la version chiffrée de la DEK est conservée.

## Contenu

```
docker-compose.yml   LocalStack (S3 + KMS) + conteneur "tp" (Python, SoftHSM, Go)
Dockerfile           image du conteneur "tp" (SoftHSM 2.6.1 compilé depuis les sources, comme le sujet)
run_all.sh           lance les TP dans le conteneur
src/
  crypto_aes.py      AES-CBC de l'annexe du TP1
  tp1_kms.py         TP1 - KMS (clients boto3 partagés avec le TP3)
  tp2_hsm.sh/.py     TP2 - HSM (softhsm2-util puis PKCS#11)
  tp3_byok.py        TP3 - BYOK (réutilise le TP1)
  tp4_hyoe/          TP4 - HYOE (Go)
output/              fichiers produits par les TP
```

## Lancement

Il faut Docker Compose v2 et un jeton LocalStack (<https://app.localstack.cloud/workspace/auth-tokens>) à mettre dans le .env

```bash
./run_all.sh                      # démarre l'environnement puis lance les TP1 à TP4 ; ./run_all.sh 3 pour un seul TP
docker compose down
```

Les scripts sont relançables : clés neuves à chaque exécution, token SoftHSM supprimé en fin de TP2.
