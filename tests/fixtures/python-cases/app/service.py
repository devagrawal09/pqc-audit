import os

import boto3
import jwt as pyjwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as EdKey

from . import security
from .crypto_barrel import curves, rsa
from .settings import KEY_BITS, TOKEN_ALG


def sign(text):
    return text.upper()


def make_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)


def make_ec_key():
    return curves.generate_private_key(curves.SECP384R1())


def make_ed_key():
    return EdKey.generate()


def issue(payload, key):
    return pyjwt.encode(payload, key, algorithm=TOKEN_ALG)


def issue_from_env(payload, key):
    return pyjwt.encode(payload, key, algorithm=os.environ["JWT_ALG"])


def check_session(token, secret):
    return pyjwt.decode(token, secret, algorithms=["HS256"])


def sign_with(key, data):
    return key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


def label(text):
    return sign(text)


def kms_sign(key_id, digest):
    kms = boto3.client("kms")
    return kms.sign(KeyId=key_id, Message=digest, MessageType="DIGEST", SigningAlgorithm="RSASSA_PSS_SHA_256")


def check_with_module_constant(token, secret):
    return pyjwt.decode(token, secret, algorithms=[security.ALGORITHM])


def issue_with_module_constant(payload, key):
    return pyjwt.encode(payload, key, algorithm=security.SIGNING)
