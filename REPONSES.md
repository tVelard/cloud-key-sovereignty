# 5CS07 Sécurité des données dans le cloud - Réponses aux questions des TP 1 à 4

**Thomas Velard**

Réponses aux questions des sujets (`sujets/`). Le code et les précisions sont dans `src/`, voir `README.md`.

---

# TP1 - KMS

**1.1 (c) Quel chiffrement a été utilisé ?**
SSE-S3 (`ServerSideEncryption: AES256`) : S3 chiffre le fichier côté serveur en AES-256 avec ses
propres clés.

**1.2 Peut-on voir la clé qui a été utilisée automatiquement pour le chiffrement du fichier ? Pourquoi ?**
Non, `ListKeys` renvoie `[]`. SSE-S3 utilise des clés gérées par S3 (*AWS owned keys*) : ce ne sont pas
des clés KMS de notre compte, et leurs métadonnées ne nous sont pas accessibles.

**1.3 Que remarque-t-on ?**
Une clé KMS apparaît dans notre compte : S3 a créé sa clé KMS par défaut (`aws/s3`) pour chiffrer le
fichier.

**1.4 Qui gère la clé ?**
c'est AWS qui gère la cl, car c'est une *AWS managed key*

**1.5 Que remarque-t-on ? Cette clé est-elle une KEK ou une DEK ?**
Le nouvel upload utilise la même clé KMS, aucune nouvelle clé n'est créée. C'est donc une KEK : une
DEK est unique par donnée, or celle-ci sert pour deux fichiers ; et une clé KMS ne sort jamais de KMS,
donc S3 ne peut pas s'en servir directement pour chiffrer un fichier. Elle chiffre les data keys qui,
elles, chiffrent les fichiers.

**2.1 Est-il possible d'afficher la clé en clair ? Où est stockée la clé ?**
Non, aucune fonction KMS ne renvoie la CMK, `describe_key` ne donne que ses métadonnées. Elle est
stockée uniquement dans KMS (dans des HSM côté AWS) ; toutes les opérations se font à l'intérieur de
KMS.

**2.2 Quel intérêt d'avoir la clé en clair ? Et en chiffré ? Est-ce qu'AWS KMS stocke cette clé ?**
- En clair : c'est elle qui chiffre réellement les données, en local. Elle ne doit jamais être stockée.
- En chiffré : on peut la stocker sans risque à côté des données ; elle n'est utilisable qu'en la
  faisant déchiffrer par KMS, ce qui exige les droits sur la CMK.
- KMS ne stocke pas la data key, ni en clair ni chiffrée. Il la génère, la renvoie et l'oublie.

**2.6 Faudrait-il générer une nouvelle CDK ? Une nouvelle CMK ?**
- Une nouvelle CDK : oui, une DEK par donnée. Une fuite n'expose alors qu'un seul document.
- Une nouvelle CMK : non, une seule KEK suffit à encapsuler toutes les CDK. On n'en crée une autre que
  pour séparer des droits d'accès.

**3.1 La rotation automatique est-elle activée ? Quelle est la durée par défaut ?**
Non (`KeyRotationEnabled: False`), on l'active avec `enable_key_rotation`. La période par défaut est de
365 jours.

**3.2 La rotation a-t-elle bien eu lieu ?**
Oui : `CurrentKeyMaterialId` change alors que l'id de la clé reste le même. Les deux chiffrés de "abc"
diffèrent, mais cela ne prouve rien à lui seul (IV aléatoire).

**3.3 Arrivera-t-on à déchiffrer le fichier ? L'hypothèse était-elle correcte ? Pourquoi ?**
Hypothèse : oui. Elle est vérifiée, le download fonctionne. KMS conserve l'ancien matériel et ne s'en
sert plus que pour déchiffrer ; le blob de la CDK indique quelle version l'a chiffré.

**3.4 Une clé peut-elle posséder plusieurs alias ?**
Oui. En revanche, un alias ne désigne qu'une seule clé.

**3.6 Que se passe-t-il ? Comment l'expliquer ?**
Le download échoue (`IncorrectKeyException`). L'alias pointe vers la nouvelle CMK, mais la CDK est
toujours chiffrée par l'ancienne : une rotation manuelle crée une clé sans lien avec l'ancienne.

**4.1 Peut-on encore déchiffrer le fichier ?**
Non (`KeyState: Disabled`, `DisabledException`) : KMS refuse de déchiffrer la CDK.

**4.2 Est-il possible de supprimer la clé immédiatement ?**
Non, `schedule_key_deletion` impose un délai de 7 à 30 jours (1 jour donne `ValidationException`).

---

# TP2 - HSM

**3.2 Quels sont les deux rôles qui vont interagir avec le HSM ?**
- Le Security Officer (SO), qui administre le token (initialisation, PIN).
- Le User, qui crée et utilise les clés.

**3.3 Quel champ a été généré automatiquement à l'initialisation du token ?**
Le numéro de série du token (le token est aussi réassigné à un nouveau slot).

**4.4 Est-il possible d'afficher la clé en clair ? Est-ce qu'un autre rôle peut le faire ?**
Non : lire sa valeur lève `AttributeSensitive` (`CKA_SENSITIVE=True`, `CKA_EXTRACTABLE=False`). Aucun
autre rôle ne le peut : le SO ne voit même pas la clé, qui est privée (`CKA_PRIVATE=True`).

**4.5 Que se passe-t-il ?**
La session est publique (`UserType.NOBODY`) : `get_key` lève `NoSuchKey` (les objets privés sont
invisibles) et `generate_key` lève `UserNotLoggedIn`.

**4.7 Peut-on récupérer la clé créée précédemment ?**
Non, `get_key` lève `NoSuchKey` : la clé est privée, seul le User y a accès.

---

# TP3 - BYOK

**Q1 Dans une architecture réelle, comment génère-t-on et où stocke-t-on la clé ?**
On la génère dans un HSM sur site (certifié FIPS 140-2/3), avec une procédure contrôlée (cérémonie de
clé, audit). On la stocke dans ce HSM, avec une sauvegarde chiffrée. Elle n'en sort que chiffrée par la
clé d'import d'AWS.

**Q3 À quoi sert-il de chiffrer notre clé avec la clé générée par AWS ?**
À la transporter jusqu'à KMS sans qu'elle soit jamais en clair : seule la clé privée d'AWS (dans ses
HSM) peut la déchiffrer, et le token d'import limite l'import à cette clé KMS et à une durée de
validité.

**Q5 Quel intérêt d'avoir un délai d'expiration ?**
À la date d'expiration, AWS efface le matériel tout seul : AWS n'en garde qu'une copie temporaire, et
on doit réimporter régulièrement, ce qui vérifie que notre sauvegarde est valide.

**Q7 Quels sont les avantages et les inconvénients de BYOK ?**

| Avantages | Inconvénients |
|---|---|
| On contrôle la génération de la clé (aléa, conformité) | Si on perd notre copie et que le matériel expire, les données sont perdues |
| On garde l'original : sauvegarde, moins de dépendance au fournisseur | Il faut notre propre infrastructure sûre (HSM, sauvegardes) |
| Révocation immédiate (suppression du matériel), expiration automatique | En usage, la clé est en clair dans les HSM d'AWS |
| On garde l'intégration de KMS (S3, IAM, CloudTrail) | Pas de rotation automatique, exploitation plus lourde |

---

# TP4 - HYOE

**2.3 Le fichier est-il chiffré sur S3 ?**
Oui, en SSE-S3 (`ServerSideEncryption="AES256"`), côté serveur avec des clés gérées par S3.

**2.5 Le chiffrement se fait-il côté client ou côté serveur ? AWS a-t-il accès au fichier en clair ?**
Côté serveur (`SSEAlgorithm=AES256`). Oui, AWS a accès au clair : il le reçoit en clair, détient les
clés et le déchiffre à chaque `GetObject`.

**3.1 Qu'est-ce que l'encryption client a de plus qu'un client S3 classique ? Comment est-il défini ?**
Il est créé par `client.New(s3Client, cmm)`. Il redéfinit `PutObject` et `GetObject` pour chiffrer
avant l'envoi et déchiffrer après la réception, avec le matériel fourni par le CMM. Il est défini comme
une structure qui embarque le client S3 classique et des options (dont le CMM) :
```go
type S3EncryptionClientV3 struct {
    *s3.Client
    Options EncryptionClientOptions
}
```

**3.5 GetEncryptionMaterials**
Le nonce est neuf à chaque objet : en GCM, réutiliser un couple (clé, nonce) casse la confidentialité
et l'intégrité. On ne fournit pas d'`EncryptedKey`, donc rien sur la clé n'est envoyé à S3
(`x-amz-key-v2` reste vide). `KeyringAlgorithm` n'est pas demandé par le sujet, mais sans lui le
client ne reconnaît plus l'objet comme chiffré au moment du `GetObject`.

**3.6 Comment récupérer le vecteur d'initialisation ?**
Le client l'enregistre en clair dans la métadonnée `x-amz-iv` de l'objet et nous le repasse dans
`req.Iv` au déchiffrement. L'IV n'a pas besoin d'être secret, seulement unique.

**3.7 Upload avec le S3 encryption client**
L'objet fait 30 octets (14 de chiffré et 16 de tag GCM). Le client S3 classique n'obtient que des
octets illisibles ; le client de chiffrement retrouve le texte et vérifie le tag, donc un objet
modifié sur S3 serait refusé.

**3.8 Bucket sans chiffrement par défaut**
`DeleteBucketEncryption` réussit, mais le bucket reste en `AES256` : depuis 2023, AWS (et LocalStack)
ne permet plus de désactiver le SSE-S3. S3 ne reçoit cependant que du contenu déjà chiffré par nous :
aucun chiffrement côté serveur ne porte sur le clair, et AWS n'a aucune information sur la clé.
