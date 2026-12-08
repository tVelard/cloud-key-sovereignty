"""Fonctions AES de l'annexe du TP1 (reprises telles quelles), utilisées par la partie 2."""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

# fonctions de chiffrement et déchiffrement AES

# Fonction qui chiffre le plaintext avec AES en utilisant la clé passée en entrée.
# Elle retourne le chiffré concaténé avec le vecteur d'initialisation qui a été utilisé
# pour le chiffrement
# iv (16 bytes) | ciphertext
def EncryptAES(key, plaintext):
    # vecteur d'initialisation, unique par fichier
    iv = os.urandom(16)
    # ajout de padding au plaintext
    padder = padding.PKCS7(128).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()
    # chiffrement AES
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    # concaténation avec l'iv
    ciphertext_with_iv = iv + ciphertext
    return ciphertext_with_iv

# Déchiffre le chiffré produit avec AES grâce à la clé passée en entrée.
# Le chiffré doit être de la forme suivante : iv (16 bytes) | ciphertext
def DecryptAES(key, ciphertext):
    # récupération du vecteur d'initialisation
    iv = ciphertext[:16]
    ciphertext_without_iv = ciphertext[16:]
    # déchiffrement
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext_without_iv) + decryptor.finalize()
    # unpadding
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    return plaintext
