"""TP1 - KMS : S3 et KMS avec boto3 sur LocalStack.
"""

import boto3
from botocore.exceptions import ClientError

from crypto_aes import DecryptAES, EncryptAES

# Clients S3 et KMS vers LocalStack, comme dans l'exemple du sujet (réutilisés par le TP3).
# Identifiants "test" fictifs : aucune ressource AWS réelle n'est utilisée.
s3_client = boto3.client(
    's3',
    region_name='us-east-1',
    endpoint_url='http://localstack:4566',
    aws_access_key_id="test",
    aws_secret_access_key="test"
)
kms_client = boto3.client(
    'kms',
    region_name='us-east-1',
    endpoint_url='http://localstack:4566',
    aws_access_key_id="test",
    aws_secret_access_key="test"
)

# Bucket commun aux TP1 et TP3
BUCKET = "bucket-thomas-velard"


# Partie 1 - Première analyse : S3 et clés KMS existantes

def CreateBucket(S3client, bucketName):
    """1.1(a) Crée le bucket (sans erreur s'il existe déjà)."""
    try:
        S3client.create_bucket(Bucket=bucketName)
        print(f'> bucket "{bucketName}" créé')
    except ClientError as e:
        if e.response["Error"]["Code"] != "BucketAlreadyOwnedByYou":
            raise
        print(f'> bucket "{bucketName}" déjà existant')


def ListBuckets(S3client):
    """1.1(a) Retourne les noms des buckets du compte."""
    return [b["Name"] for b in S3client.list_buckets()["Buckets"]]


def UploadFile(S3client, bucket, src_file, dest_file, kms=False):
    """1.1(b) Upload src_file dans bucket sous le nom dest_file.
    1.3 kms=True : chiffrement côté serveur "aws:kms" avec la clé par défaut de S3.
    TP3 kms=<id de clé> : chiffrement côté serveur avec cette clé KMS précise."""
    extra = {}
    if kms:
        extra["ServerSideEncryption"] = "aws:kms"
    if isinstance(kms, str):
        extra["SSEKMSKeyId"] = kms
    with open(src_file, "rb") as f:
        response = S3client.put_object(Bucket=bucket, Key=dest_file, Body=f.read(), **extra)
    print(f'> "{src_file}" uploadé en "{dest_file}" - ServerSideEncryption : '
          f'{response.get("ServerSideEncryption")}')


def ListBucketFiles(S3client):
    """1.1(d) Affiche chaque bucket et ses fichiers.
    1.5 Affiche aussi l'id de la clé KMS du fichier (head_object), s'il y en a une."""
    for name in ListBuckets(S3client):
        print(f"Bucket {name}")
        for obj in S3client.list_objects(Bucket=name).get("Contents", []):
            head = S3client.head_object(Bucket=name, Key=obj["Key"])
            print(f"  - {obj['Key']} | clé KMS : {head.get('SSEKMSKeyId', 'aucune')}")


def ListKeys(KMSclient):
    """1.2 Retourne les ID des clés du compte KMS.
    1.4 Décrit aussi chaque clé listée."""
    ids = [k["KeyId"] for k in KMSclient.list_keys()["Keys"]]
    for key_id in ids:
        DescribeKey(KMSclient, key_id)
    return ids


def DescribeKey(KMSclient, keyID):
    """1.4 Affiche la description, les algorithmes supportés et les métadonnées de la clé."""
    meta = KMSclient.describe_key(KeyId=keyID)["KeyMetadata"]
    print(f"> Clé {keyID}")
    print(f"    Description : {meta.get('Description')}")
    print(f"    Algorithmes : {meta.get('EncryptionAlgorithms')}")
    print(f"    Gérée par   : {meta.get('KeyManager')}")
    print("    Métadonnées :")
    for k, v in meta.items():
        print(f"      {k} : {v}")


# Partie 2 - Génération et utilisation de clés KEK (CMK) / DEK (CDK)

def CreateCMK(KMSclient, description):
    """2.1 Crée une Customer Managed Key avec la description donnée et retourne son identifiant."""
    response = KMSclient.create_key(Description=description)
    return response["KeyMetadata"]["KeyId"]


def CreateCDK(KMSclient, id_CMK, dest_file):
    """2.2 crée une Customer Data Key (CDK) encapsulée par la CMK id_CMK, et retourne (clair, chiffré).
    2.3 stocke la CDK chiffrée dans dest_file (jamais le clair)."""
    response = KMSclient.generate_data_key(KeyId=id_CMK, KeySpec="AES_256")
    with open(dest_file, "wb") as f:
        f.write(response["CiphertextBlob"])
    return response["Plaintext"], response["CiphertextBlob"]


def UploadFileWithCDK(
    S3client, KMSclient, CDK_file, id_CMK, src_file, dest_file, bucketName
):
    """2.4 Chiffre src_file en local avec la CDK stockée dans CDK_file, puis l'upload sous dest_file."""
    with open(CDK_file, "rb") as f:
        cdk_plain = KMSclient.decrypt(CiphertextBlob=f.read(), KeyId=id_CMK)["Plaintext"]
    with open(src_file, "rb") as f:
        encrypted = EncryptAES(cdk_plain, f.read())
    S3client.put_object(Bucket=bucketName, Key=dest_file, Body=encrypted)
    print(f'> "{src_file}" chiffré avec la CDK "{CDK_file}" et uploadé en "{dest_file}"')


def DownloadFileWithCDK(
    S3client, KMSclient, CDK_file, id_CMK, src_file, dest_file, bucketName
):
    """2.5 Télécharge src_file depuis S3, le déchiffre avec la CDK stockée dans CDK_file, l'écrit dans dest_file."""
    with open(CDK_file, "rb") as f:
        cdk_plain = KMSclient.decrypt(CiphertextBlob=f.read(), KeyId=id_CMK)["Plaintext"]
    encrypted = S3client.get_object(Bucket=bucketName, Key=src_file)["Body"].read()
    with open(dest_file, "wb") as f:
        f.write(DecryptAES(cdk_plain, encrypted))
    print(f'> "{src_file}" téléchargé, déchiffré avec la CDK "{CDK_file}" et écrit dans "{dest_file}"')


# Partie 3 - Rotation de clés et alias

def EnableAutomaticRotation(KMSclient, keyID):
    """3.1 Affiche l'état de la rotation automatique et l'active si besoin."""
    status = KMSclient.get_key_rotation_status(KeyId=keyID)
    print(f"> Rotation automatique avant : {status['KeyRotationEnabled']}")
    if not status["KeyRotationEnabled"]:
        KMSclient.enable_key_rotation(KeyId=keyID)
        status = KMSclient.get_key_rotation_status(KeyId=keyID)
    print(f"> Rotation automatique après : {status['KeyRotationEnabled']}, "
          f"période : {status.get('RotationPeriodInDays')} jours")


def EncryptTestString(KMSclient, keyID):
    """3.2 Chiffre la chaîne "abc" avec la clé KMS keyID et retourne le chiffré."""
    return KMSclient.encrypt(KeyId=keyID, Plaintext=b"abc")["CiphertextBlob"]


def RotateOnDemand(KMSclient, id_CMK):
    """3.2 Rotation immédiate (sur demande) de la CMK."""
    KMSclient.rotate_key_on_demand(KeyId=id_CMK)
    print(f"> Rotation sur demande de {id_CMK} effectuée")


def CreateAlias(KMSclient, aliasName, keyID):
    """3.4 Crée l'alias aliasName vers keyID (le repointe s'il existe déjà, pour pouvoir relancer)."""
    try:
        KMSclient.create_alias(AliasName=aliasName, TargetKeyId=keyID)
        print(f'> Alias "{aliasName}" créé -> {keyID}')
    except KMSclient.exceptions.AlreadyExistsException:
        UpdateAlias(KMSclient, aliasName, keyID)


def UpdateAlias(KMSclient, aliasName, keyID):
    """3.5 Fait pointer l'alias aliasName vers la clé keyID."""
    KMSclient.update_alias(AliasName=aliasName, TargetKeyId=keyID)
    print(f'> Alias "{aliasName}" -> {keyID}')


def RotateManually(KMSclient, keyID):
    """3.5 Crée une nouvelle clé KMS, fait pointer les alias de keyID vers elle, retourne son id."""
    new_key_id = CreateCMK(KMSclient, "CMK de Thomas Velard (rotation manuelle)")
    for alias in KMSclient.list_aliases(KeyId=keyID)["Aliases"]:
        UpdateAlias(KMSclient, alias["AliasName"], new_key_id)
    return new_key_id


def ReEncrypt(KMSclient, old_key_id, new_key_id, encrypted_data_file):
    """3.7 Rechiffre le contenu de encrypted_data_file (chiffré par old_key_id) avec new_key_id, sur place."""
    with open(encrypted_data_file, "rb") as f:
        blob = f.read()
    new_blob = KMSclient.re_encrypt(CiphertextBlob=blob, SourceKeyId=old_key_id,
                                    DestinationKeyId=new_key_id)["CiphertextBlob"]
    with open(encrypted_data_file, "wb") as f:
        f.write(new_blob)
    print(f'> "{encrypted_data_file}" ré-encapsulé : {old_key_id} -> {new_key_id}')


# Partie 4 - Désactivation et suppression de clés

def DisableKey(KMSclient, keyID):
    """4.1 Désactive la clé keyID et affiche son état."""
    KMSclient.disable_key(KeyId=keyID)
    print(f"> Clé {keyID} : {KMSclient.describe_key(KeyId=keyID)['KeyMetadata']['KeyState']}")


def ScheduleKeyDeletion(KMSclient, keyID):
    """4.2 Programme la suppression de keyID avec le délai minimum (7 jours)."""
    response = KMSclient.schedule_key_deletion(KeyId=keyID, PendingWindowInDays=7)
    state = KMSclient.describe_key(KeyId=keyID)["KeyMetadata"]["KeyState"]
    print(f"> Clé {keyID} : {state}, suppression prévue le {response['DeletionDate']}")


# Déroulé du TP, dans l'ordre des questions

if __name__ == "__main__":
    MY_FILE = "thomas_velard.txt"

    print("=== Question 1.1 ===")
    CreateBucket(s3_client, BUCKET)              # (a)
    print("Buckets :", ListBuckets(s3_client))
    with open(MY_FILE, "w") as f:                # (c)
        f.write("Thomas Velard\n")
    # SSE-S3 (AES256) est appliqué par défaut à tout objet S3 depuis janvier 2023.
    UploadFile(s3_client, BUCKET, MY_FILE, MY_FILE)  # (b)
    ListBucketFiles(s3_client)                   # (d)

    print("\n=== Question 1.2 ===")
    print("Clés KMS :", ListKeys(kms_client))

    print("\n=== Questions 1.3 / 1.4 ===")
    UploadFile(s3_client, BUCKET, MY_FILE, "thomas_velard_kms.txt", kms=True)
    # 1.4 : ListKeys décrit aussi chaque clé. LocalStack affiche KeyManager=CUSTOMER pour la clé aws/s3,
    # alors qu'AWS affiche KeyManager=AWS (AWS managed key) : approximation de l'émulateur.
    print("Clés KMS :", ListKeys(kms_client))

    print("\n=== Question 1.5 ===")
    UploadFile(s3_client, BUCKET, MY_FILE, "thomas_velard_kms2.txt", kms=True)
    ListBucketFiles(s3_client)

    print("\n=== Question 2.1 ===")
    MY_CMK_ID = CreateCMK(kms_client, "CMK de Thomas Velard")
    print(f"Ma CMK : {MY_CMK_ID}")

    print("\n=== Questions 2.2 / 2.3 ===")
    CDK_FILE = "cdk_thomas_velard.bin"
    cdk_plain, cdk_cipher = CreateCDK(kms_client, MY_CMK_ID, CDK_FILE)
    # le clair n'est affiché que pour la démonstration : il n'est jamais stocké
    print(f"CDK en clair   ({len(cdk_plain)} octets) : {cdk_plain.hex()}")
    print(f"CDK chiffrée   ({len(cdk_cipher)} octets) : {cdk_cipher.hex()}")
    print(f'CDK chiffrée stockée dans "{CDK_FILE}"')
    # Le blob chiffré contient une référence à la CMK (dans LocalStack, son id en ASCII au début) :
    # c'est ce qui permet à decrypt de retrouver la CMK.

    print("\n=== Question 2.4 ===")
    UploadFileWithCDK(s3_client, kms_client, CDK_FILE, MY_CMK_ID,
                      MY_FILE, "thomas_velard_cdk.txt", BUCKET)
    obj = s3_client.get_object(Bucket=BUCKET, Key="thomas_velard_cdk.txt")
    body = obj["Body"].read()
    print(f"Contenu stocké sur S3 (chiffré, {len(body)} octets) : {body.hex()}")
    # S3 ne voit que IV (16 octets) || chiffré ; il ajoute quand même son SSE-S3 par défaut par-dessus.
    print(f"ServerSideEncryption appliqué par S3 : {obj.get('ServerSideEncryption')}")

    print("\n=== Question 2.5 ===")
    DownloadFileWithCDK(s3_client, kms_client, CDK_FILE, MY_CMK_ID,
                        "thomas_velard_cdk.txt", "thomas_velard_dechiffre.txt", BUCKET)
    with open(MY_FILE, "rb") as a, open("thomas_velard_dechiffre.txt", "rb") as b:
        assert a.read() == b.read()
    print("> Fichier déchiffré identique à l'original : OK")

    print("\n=== Question 3.1 ===")
    # Période par défaut de 365 jours, réglable entre 90 et 2560 jours.
    EnableAutomaticRotation(kms_client, MY_CMK_ID)

    print("\n=== Question 3.2 ===")
    # list_key_rotations n'est pas implémentée par LocalStack : on prouve la rotation par CurrentKeyMaterialId.
    # Deux chiffrés différents ne prouvent rien seuls : l'IV de KMS est aléatoire.
    meta = kms_client.describe_key(KeyId=MY_CMK_ID)["KeyMetadata"]
    print(f"Matériel de clé avant : {meta.get('CurrentKeyMaterialId')}")
    c1 = EncryptTestString(kms_client, MY_CMK_ID)
    RotateOnDemand(kms_client, MY_CMK_ID)
    c2 = EncryptTestString(kms_client, MY_CMK_ID)
    meta = kms_client.describe_key(KeyId=MY_CMK_ID)["KeyMetadata"]
    print(f"Matériel de clé après : {meta.get('CurrentKeyMaterialId')}")
    print(f'"abc" chiffré avant rotation : {c1.hex()}')
    print(f'"abc" chiffré après rotation : {c2.hex()}')
    print("Les deux se déchiffrent :",
          kms_client.decrypt(CiphertextBlob=c1)["Plaintext"], kms_client.decrypt(CiphertextBlob=c2)["Plaintext"])

    print("\n=== Question 3.3 ===")
    # Le fichier dépend de la CDK, qui n'a pas changé ; KMS garde l'ancien matériel pour déchiffrer la CDK.
    DownloadFileWithCDK(s3_client, kms_client, CDK_FILE, MY_CMK_ID, "thomas_velard_cdk.txt", "thomas_velard_dechiffre.txt", BUCKET)

    print("\n=== Question 3.4 ===")
    # Les opérations cryptographiques acceptent un alias ; les opérations de gestion (rotation,
    # désactivation, suppression) exigent l'id ou l'ARN.
    ALIAS = "alias/cmk-thomas-velard"
    CreateAlias(kms_client, ALIAS, MY_CMK_ID)
    UploadFileWithCDK(s3_client, kms_client, CDK_FILE, ALIAS,
                      MY_FILE, "thomas_velard_alias.txt", BUCKET)
    DownloadFileWithCDK(s3_client, kms_client, CDK_FILE, ALIAS, "thomas_velard_alias.txt", "thomas_velard_alias_dechiffre.txt", BUCKET)

    print("\n=== Questions 3.5 / 3.6 ===")
    new_cmk_id = RotateManually(kms_client, MY_CMK_ID)
    print(f"Nouvelle CMK : {new_cmk_id}")
    try:
        DownloadFileWithCDK(s3_client, kms_client, CDK_FILE, ALIAS, "thomas_velard_alias.txt", "thomas_velard_alias_dechiffre.txt", BUCKET)
    except ClientError as e:
        print(f"> Échec du download : {e.response['Error']['Code']} - {e.response['Error']['Message']}")

    print("\n=== Question 3.7 ===")
    # On ne rechiffre que la CDK, pas le fichier : c'est l'intérêt du chiffrement d'enveloppe.
    # La CDK en clair ne sort pas de KMS pendant re_encrypt.
    ReEncrypt(kms_client, MY_CMK_ID, new_cmk_id, CDK_FILE)
    DownloadFileWithCDK(s3_client, kms_client, CDK_FILE, ALIAS, "thomas_velard_alias.txt", "thomas_velard_alias_dechiffre.txt", BUCKET)
    with open(MY_FILE, "rb") as a, open("thomas_velard_alias_dechiffre.txt", "rb") as b:
        assert a.read() == b.read()
    print("> Fichier déchiffré identique à l'original : OK")

    print("\n=== Question 4.1 ===")
    # La désactivation est réversible avec enable_key.
    DisableKey(kms_client, new_cmk_id)
    try:
        DownloadFileWithCDK(s3_client, kms_client, CDK_FILE, ALIAS, "thomas_velard_alias.txt", "thomas_velard_alias_dechiffre.txt", BUCKET)
    except ClientError as e:
        print(f"> Échec du download : {e.response['Error']['Code']} - {e.response['Error']['Message']}")

    print("\n=== Question 4.2 ===")
    # Délai imposé de 7 à 30 jours ; pendant ce délai la clé est en PendingDeletion et on peut annuler.
    try:
        kms_client.schedule_key_deletion(KeyId=new_cmk_id, PendingWindowInDays=1)
    except ClientError as e:
        print(f"> Délai de 1 jour refusé : {e.response['Error']['Code']} - {e.response['Error']['Message']}")
    ScheduleKeyDeletion(kms_client, MY_CMK_ID)
    ScheduleKeyDeletion(kms_client, new_cmk_id)
