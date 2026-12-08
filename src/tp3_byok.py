"""TP3 - BYOK : import de notre propre clé dans AWS KMS (LocalStack) avec boto3.
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Même setup que le TP1 : clients, bucket et fonctions S3 repris de tp1_kms.py
from tp1_kms import BUCKET, CreateBucket, UploadFile, kms_client, s3_client


def CreateLocalKey(dest_file):
    """Q1 Génère une clé symétrique de 256 bits et la stocke sur la machine."""
    key = AESGCM.generate_key(bit_length=256)  # 32 octets bruts : le format attendu par KMS
    with open(dest_file, "wb") as f:
        f.write(key)
    print(f"> clé locale ({len(key) * 8} bits) écrite dans {dest_file}")
    return key


def CreateKMSKeyNoMaterial(KMSclient, description):
    """Q2 Crée une clé KMS sans matériel cryptographique (Origin=EXTERNAL) et retourne son id.
    Elle reste en PendingImport, inutilisable, tant qu'aucun matériel n'est importé."""
    meta = KMSclient.create_key(Description=description, Origin="EXTERNAL")["KeyMetadata"]
    print(f"> clé KMS créée : {meta['KeyId']} | Origin={meta['Origin']} | KeyState={meta['KeyState']}")
    return meta["KeyId"]


def GetImportParameters(KMSclient, key_id):
    """Q3 Récupère la clé publique RSA d'encapsulation et le token d'import.
    Sur AWS ils sont valables 24 h ; LocalStack les donne valables environ 100 jours (token de 8 octets).
    Chiffrement asymétrique : aucun secret à partager avec AWS pour transporter la clé."""
    params = KMSclient.get_parameters_for_import(
        KeyId=key_id,
        WrappingAlgorithm="RSAES_OAEP_SHA_256",
        WrappingKeySpec="RSA_2048",
    )
    wrapping_key = serialization.load_der_public_key(params["PublicKey"])
    print(f"> clé d'encapsulation RSA-{wrapping_key.key_size}, token d'import de "
          f"{len(params['ImportToken'])} octets, valable jusqu'au {params['ParametersValidTo']}")
    return wrapping_key, params["ImportToken"]


def EncryptKey(wrapping_key, imported_key):
    """Q4 Chiffre notre clé avec la clé publique d'import (RSAES-OAEP-SHA256, l'algorithme annoncé à AWS).
    Résultat : 256 octets, la taille d'un module RSA-2048."""
    encrypted = wrapping_key.encrypt(
        imported_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    print(f"> clé chiffrée : {len(encrypted)} octets")
    return encrypted


def ImportKey(KMSclient, key_id, import_token, encrypted_key):
    """Q5 Importe la clé chiffrée dans KMS.
    Avec ExpirationModel=KEY_MATERIAL_EXPIRES et ValidTo, AWS efface le matériel à cette date
    (LocalStack n'applique pas l'expiration). On peut aussi le retirer immédiatement avec
    delete_imported_key_material, sans le délai de 7 à 30 jours d'une suppression de clé."""
    KMSclient.import_key_material(
        KeyId=key_id,
        ImportToken=import_token,
        EncryptedKeyMaterial=encrypted_key,
        ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE",
    )
    meta = KMSclient.describe_key(KeyId=key_id)["KeyMetadata"]
    print(f"> matériel importé : KeyState={meta['KeyState']} | ExpirationModel={meta.get('ExpirationModel')}")


def DownloadFile(S3client, bucket_name, src_file, dest_file):
    """Q6 Download : S3 demande lui-même à KMS de déchiffrer, rien à passer côté client."""
    r = S3client.get_object(Bucket=bucket_name, Key=src_file)
    with open(dest_file, "wb") as f:
        f.write(r["Body"].read())
    print(f"> download {bucket_name}/{src_file} -> {dest_file} | {r['ServerSideEncryption']} | {r['SSEKMSKeyId']}")


if __name__ == "__main__":
    KEY_FILE = "byok_key.bin"
    SRC = "thomas_velard_byok.txt"
    DST = "thomas_velard_byok_dechiffre.txt"

    print("===== Q1 =====")
    local_key = CreateLocalKey(KEY_FILE)

    print("\n===== Q2 =====")
    key_id = CreateKMSKeyNoMaterial(kms_client, "BYOK de Thomas Velard")

    print("\n===== Q3 =====")
    wrapping_key, import_token = GetImportParameters(kms_client, key_id)

    print("\n===== Q4 =====")
    encrypted_key = EncryptKey(wrapping_key, local_key)

    print("\n===== Q5 =====")
    ImportKey(kms_client, key_id, import_token, encrypted_key)

    print("\n===== Q6 =====")
    with open(SRC, "w") as f:
        f.write("Fichier de Thomas Velard chiffré avec une clé BYOK.\n")
    CreateBucket(s3_client, BUCKET)
    UploadFile(s3_client, BUCKET, SRC, SRC, kms=key_id)  # fonction du TP1, avec notre clé
    DownloadFile(s3_client, BUCKET, SRC, DST)
    with open(SRC, "rb") as a, open(DST, "rb") as b:
        assert a.read() == b.read()
    print("> fichier téléchargé identique à l'original")

    # Fin du TP : suppression de la clé (délai minimum de 7 jours)
    kms_client.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    print(f"\n> clé {key_id} programmée pour suppression (7 jours)")
