"""TP2 - HSM : manipulations PKCS#11 sur SoftHSM avec python-pkcs11 (partie 4 du sujet).

Lancé par tp2_hsm.sh, qui initialise d'abord le token (partie 3) puis le supprime à la fin.
"""

import pkcs11
from pkcs11 import Attribute, KeyType, UserType
from pkcs11.exceptions import AttributeSensitive, NoSuchKey, PKCS11Error

# initialiser la bibliothèque
softHSM_path = "/usr/local/lib/softhsm/libsofthsm2.so"
lib = pkcs11.lib(softHSM_path)

TOKEN_LABEL = "my token"
USER_PIN = "1234"
SO_PIN = "5678"

print("===== 4.1 =====")
for slot in lib.get_slots():
    print(f"slot id={slot.slot_id} | description='{slot.slot_description.strip()}'")

print("\n===== 4.2 =====")
token = lib.get_token(token_label=TOKEN_LABEL)
print(f"token '{token.label}' -> numéro de série : {token.serial.decode()}")

print("\n===== 4.3 =====")
session = token.open(user_pin=USER_PIN, rw=True)
print(f"session ouverte, user type : {session.user_type!r}")

print("\n===== 4.4 =====")
# Clé de session (CKA_TOKEN=False par défaut) : elle disparaît à la fermeture de la session.
# Le HSM ne renvoie qu'un handle et fait les opérations lui-même ; ces attributs ne peuvent plus être assouplis.
session.generate_key(KeyType.AES, 256, label="my AES key")
key = session.get_key(label="my AES key")
print(f"clé trouvée : label='{key.label}', key type : {key.key_type!r}")
print(f"CKA_SENSITIVE={key[Attribute.SENSITIVE]} CKA_EXTRACTABLE={key[Attribute.EXTRACTABLE]} "
      f"CKA_PRIVATE={key[Attribute.PRIVATE]}")
try:
    print("valeur :", key[Attribute.VALUE].hex())
except AttributeSensitive as e:
    print(f"lecture de la clé en clair refusée : {type(e).__name__}")

print("\n===== 4.5 =====")
# Le login PKCS#11 est partagé par toutes les sessions de l'application :
# on ferme la session utilisateur pour que la nouvelle session soit vraiment publique.
session.close()
session = token.open(rw=True)  # sans user pin
print(f"session ouverte, user type : {session.user_type!r}")
try:
    session.get_key(label="my AES key")
    print("clé trouvée")
except NoSuchKey:
    print("get_key('my AES key') -> NoSuchKey")
try:
    session.generate_key(KeyType.AES, 256, label="public key try")
    print("génération OK")
except PKCS11Error as e:
    print(f"generate_key -> {type(e).__name__}")
session.close()
session = token.open(user_pin=USER_PIN, rw=True)  # on remet le user pin

print("\n===== 4.6 =====")
# store=True -> CKA_TOKEN=True : la clé est enregistrée dans le stockage du token
# (/var/lib/softhsm/tokens/<uuid>/) et survit à la session.
pk = session.generate_key(KeyType.AES, 256, label="my persistent AES key", store=True)
print(f"clé persistante '{pk.label}' créée : CKA_TOKEN={pk[Attribute.TOKEN]}")

print("\n===== 4.7 =====")
# Le SO administre le token mais n'utilise pas les clés : il ne voit pas les objets privés du User.
session.close()
with token.open(so_pin=SO_PIN, rw=True, user_type=UserType.SO) as so:
    print(f"session ouverte, user type : {so.user_type!r}")
    try:
        so.get_key(label="my persistent AES key")
        print("clé 'my persistent AES key' récupérée")
    except NoSuchKey:
        print("get_key('my persistent AES key') -> NoSuchKey")
