
"""filecrypt.py: locks a file with a password using AES-256-GCM and PBKDF2."""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b'FLCK'
VERSION = 1
KDF_PBKDF2_SHA256 = 1
ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 10_000_000

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
HEADER_SIZE = 38
MAX_SIZE = 200 * 1024 * 1024


@dataclass
class Header:
    version: int
    kdf: int
    iterations: int
    salt: bytes
    nonce: bytes


class DecryptError(Exception):
    """Wrong password or modified encrypted file."""


# Small helpers

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def human_size(size: int) -> str:
    if size < 1024:
        return f'{size:,} bytes'

    for unit in ('KB', 'MB', 'GB'):
        size /= 1024
        if size < 1024 or unit == 'GB':
            return f'{size:.1f} {unit}'


def read_limited(path, limit: int = MAX_SIZE) -> bytes:
    path = Path(path)
    size = path.stat().st_size

    if size > limit:
        raise ValueError(
            f'{path.name} is {human_size(size)}: '
            f'File Lock handles files up to {human_size(limit)}'
        )

    return path.read_bytes()


# TODO 1: Make the key

def derive_key(password: str, salt: bytes,
               iterations: int = ITERATIONS) -> bytes:

    if not isinstance(password, str) or not password:
        raise ValueError('Password cannot be empty')

    if not isinstance(salt, bytes) or len(salt) < SALT_SIZE:
        raise ValueError('Salt must be at least 16 bytes')

    if (not isinstance(iterations, int)
            or isinstance(iterations, bool)
            or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValueError('PBKDF2 rounds are outside the allowed range')

    password = unicodedata.normalize('NFC', password)
    password_bytes = password.encode('utf-8')

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations
    )

    return kdf.derive(password_bytes)


# TODO 2: Write the header

def make_header(salt: bytes, nonce: bytes,
                iterations: int = ITERATIONS) -> bytes:

    if not isinstance(salt, bytes) or len(salt) != SALT_SIZE:
        raise ValueError('Salt must be exactly 16 bytes')

    if not isinstance(nonce, bytes) or len(nonce) != NONCE_SIZE:
        raise ValueError('Nonce must be exactly 12 bytes')

    if (not isinstance(iterations, int)
            or isinstance(iterations, bool)
            or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValueError('PBKDF2 rounds are outside the allowed range')

    return struct.pack(
        '>4sBBI16s12s',
        MAGIC,
        VERSION,
        KDF_PBKDF2_SHA256,
        iterations,
        salt,
        nonce
    )


# TODO 3: Read the header

def read_header(data: bytes) -> Header:

    if not isinstance(data, bytes):
        raise ValueError('Invalid File Lock data')

    if not data.startswith(MAGIC):
        raise ValueError('This is not a File Lock file')

    if len(data) < HEADER_SIZE + TAG_SIZE:
        raise ValueError('File Lock file is too short or was cut short')

    magic, version, kdf, iterations, salt, nonce = struct.unpack_from(
        '>4sBBI16s12s', data, 0
    )

    if magic != MAGIC:
        raise ValueError('Invalid File Lock magic')

    if version != VERSION:
        raise ValueError('Unsupported File Lock format version')

    if kdf != KDF_PBKDF2_SHA256:
        raise ValueError('Unsupported key derivation method')

    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError('Invalid PBKDF2 rounds')

    return Header(
        version=version,
        kdf=kdf,
        iterations=iterations,
        salt=salt,
        nonce=nonce
    )


# TODO 4: Encrypt the bytes

def encrypt_bytes(plain: bytes, password: str,
                  iterations: int = ITERATIONS) -> bytes:

    if not isinstance(plain, bytes):
        raise TypeError('Data must be bytes')

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    header = make_header(salt, nonce, iterations)

    key = derive_key(password, salt, iterations)

    encrypted = AESGCM(key).encrypt(
        nonce,
        plain,
        header
    )

    return header + encrypted


# TODO 5: Decrypt the bytes

def decrypt_bytes(data: bytes, password: str) -> bytes:

    header = read_header(data)

    header_bytes = data[:HEADER_SIZE]
    encrypted_data = data[HEADER_SIZE:]

    key = derive_key(
        password,
        header.salt,
        header.iterations
    )

    try:
        plain = AESGCM(key).decrypt(
            header.nonce,
            encrypted_data,
            header_bytes
        )

        return plain

    except InvalidTag:
        raise DecryptError(
            'Wrong password, or the file was changed after it was locked'
        ) from None


# TODO 6: Save the file safely

def write_atomic(path, data: bytes, overwrite: bool = False) -> None:

    path = Path(path)
    part_path = path.with_name(path.name + '.part')

    if not isinstance(data, bytes):
        raise TypeError('Data must be bytes')

    if path.exists() and not overwrite:
        raise FileExistsError(f'{path} already exists')

    created_part = False

    try:
        with open(part_path, 'xb') as file:
            created_part = True
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        if path.exists() and not overwrite:
            raise FileExistsError(f'{path} already exists')

        os.replace(part_path, path)
        created_part = False

    except BaseException:
        if created_part:
            try:
                part_path.unlink()
            except FileNotFoundError:
                pass

        raise


# Whole-file functions (already completed)

def lock_file(src, dest, password: str,
              iterations: int = ITERATIONS,
              overwrite: bool = False) -> dict:

    plain = read_limited(src)

    write_atomic(
        dest,
        encrypt_bytes(plain, password, iterations),
        overwrite
    )

    return {
        'size': len(plain),
        'locked_size': Path(dest).stat().st_size,
        'sha256': sha256_hex(plain)
    }


def unlock_file(src, dest, password: str,
                overwrite: bool = False) -> dict:

    plain = decrypt_bytes(
        read_limited(src, MAX_SIZE + HEADER_SIZE + TAG_SIZE),
        password
    )

    write_atomic(dest, plain, overwrite)

    return {
        'size': len(plain),
        'sha256': sha256_hex(plain)
    }
