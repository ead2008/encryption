import argparse
import os
import sys
import shutil
import zipfile
import logging
from pathlib import Path
from getpass import getpass
from typing import Optional


from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import secrets


SALT_SIZE = 16
NONCE_SIZE = 12
KDF_ITERATIONS = 200_000
KEY_SIZE = 32  # 256-bit
CHUNK_SIZE = 64 * 1024

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')


def derive_key_from_password(password: bytes, salt: bytes) -> bytes:
    """Derive a symmetric key from a password and salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password)


def encrypt_file(path: Path, password: bytes, out_path: Optional[Path] = None) -> Path:
    """Encrypt a file using AES-GCM. Output file has salt+nonce+ciphertext.
    Note: This implementation reads the entire file into memory before encryption.
    """
    if not path.is_file():
        raise FileNotFoundError(f"{path} not found or not a file")

    data = path.read_bytes()
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key_from_password(password, salt)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    if out_path is None:
        out_path = path.with_suffix(path.suffix + '.enc')

    with out_path.open('wb') as f:
        f.write(salt + nonce + ciphertext)

    logging.info(f'Encrypted {path} -> {out_path}')
    return out_path


def decrypt_file(path: Path, password: bytes, out_path: Optional[Path] = None) -> Path:
    """Decrypt a file produced by encrypt_file (salt+nonce+ciphertext)."""
    raw = path.read_bytes()
    if len(raw) < SALT_SIZE + NONCE_SIZE + 16:
        raise ValueError('Input file too small or not an encrypted file by this tool')

    salt = raw[:SALT_SIZE]
    nonce = raw[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = raw[SALT_SIZE + NONCE_SIZE:]

    key = derive_key_from_password(password, salt)
    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    if out_path is None:
        # strip the last .enc if present
        if path.suffix == '.enc':
            out_path = path.with_suffix('')
        else:
            out_path = path.with_suffix(path.suffix + '.dec')

    with out_path.open('wb') as f:
        f.write(plaintext)

    logging.info(f'Decrypted {path} -> {out_path}')
    return out_path


def generate_random_key() -> bytes:
    return secrets.token_bytes(KEY_SIZE)


# --- File management utilities ---

def list_dir(path: Path, recursive: bool = False):
    if path.is_dir():
        if recursive:
            for p in path.rglob('*'):
                print(p)
        else:
            for p in path.iterdir():
                print(p)
    else:
        raise NotADirectoryError(f"{path} is not a directory")


def info(path: Path):
    if not path.exists():
        raise FileNotFoundError(f'{path} does not exist')
    st = path.stat()
    print(f'Path: {path}\nType: {'Directory' if path.is_dir() else 'File'}\nSize: {st.st_size} bytes\nCreated: {st.st_ctime}\nModified: {st.st_mtime}')


def copy_path(src: Path, dst: Path, overwrite: bool = False):
    if dst.exists() and not overwrite:
        raise FileExistsError(f'{dst} exists; use overwrite to replace')
    if src.is_dir():
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
    else:
        dst_parent = dst.parent
        dst_parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    logging.info(f'Copied {src} -> {dst}')


def move_path(src: Path, dst: Path, overwrite: bool = False):
    if dst.exists() and not overwrite:
        raise FileExistsError(f'{dst} exists; use overwrite to replace')
    shutil.move(str(src), str(dst))
    logging.info(f'Moved {src} -> {dst}')


def delete_path(path: Path, recursive: bool = False):
    if path.is_dir():
        if recursive:
            shutil.rmtree(path)
        else:
            path.rmdir()
    else:
        path.unlink()
    logging.info(f'Deleted {path}')


def rename_path(src: Path, dst: Path, overwrite: bool = False):
    if dst.exists() and not overwrite:
        raise FileExistsError(f'{dst} exists; use overwrite to replace')
    src.rename(dst)
    logging.info(f'Renamed {src} -> {dst}')


def compress_path(src: Path, out_zip: Path, recursive: bool = True):
    if not src.exists():
        raise FileNotFoundError(f'{src} does not exist')
    with zipfile.ZipFile(out_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
        if src.is_dir():
            for root, dirs, files in os.walk(src):
                for f in files:
                    full = Path(root) / f
                    arcname = full.relative_to(src.parent)
                    zf.write(full, arcname)
        else:
            zf.write(src, src.name)
    logging.info(f'Compressed {src} -> {out_zip}')


def decompress_path(zip_path: Path, out_dir: Path):
    with zipfile.ZipFile(zip_path, 'r') as zf:
        zf.extractall(out_dir)
    logging.info(f'Decompressed {zip_path} -> {out_dir}')


# --- CLI ---

def parse_args():
    p = argparse.ArgumentParser(description='Simple file manager + encryption tool')
    sub = p.add_subparsers(dest='cmd', required=True)

    # list
    s = sub.add_parser('list', help='List files in directory')
    s.add_argument('path', type=Path)
    s.add_argument('-r', '--recursive', action='store_true')

    # info
    s = sub.add_parser('info', help='Show file/directory info')
    s.add_argument('path', type=Path)

    # copy
    s = sub.add_parser('copy', help='Copy file or directory')
    s.add_argument('src', type=Path)
    s.add_argument('dst', type=Path)
    s.add_argument('-f', '--force', action='store_true')

    # move
    s = sub.add_parser('move', help='Move file or directory')
    s.add_argument('src', type=Path)
    s.add_argument('dst', type=Path)
    s.add_argument('-f', '--force', action='store_true')

    # delete
    s = sub.add_parser('delete', help='Delete file or directory')
    s.add_argument('path', type=Path)
    s.add_argument('-r', '--recursive', action='store_true')

    # rename
    s = sub.add_parser('rename', help='Rename path')
    s.add_argument('src', type=Path)
    s.add_argument('dst', type=Path)
    s.add_argument('-f', '--force', action='store_true')

    # compress
    s = sub.add_parser('compress', help='Compress file or directory to zip')
    s.add_argument('src', type=Path)
    s.add_argument('out', type=Path)

    # decompress
    s = sub.add_parser('decompress', help='Decompress zip archive')
    s.add_argument('zip', type=Path)
    s.add_argument('out_dir', type=Path)

    # generate key
    s = sub.add_parser('gen-key', help='Generate a random key (hex)')

    # encrypt
    s = sub.add_parser('encrypt', help='Encrypt a file')
    s.add_argument('file', type=Path)
    s.add_argument('--password', '-p', type=str, help='Password. If omitted, you will be prompted.')
    s.add_argument('--out', '-o', type=Path, help='Output path')

    # decrypt
    s = sub.add_parser('decrypt', help='Decrypt a file')
    s.add_argument('file', type=Path)
    s.add_argument('--password', '-p', type=str, help='Password. If omitted, you will be prompted.')
    s.add_argument('--out', '-o', type=Path, help='Output path')

    return p.parse_args()


def main():
    args = parse_args()
    try:
        if args.cmd == 'list':
            list_dir(args.path, args.recursive)

        elif args.cmd == 'info':
            info(args.path)

        elif args.cmd == 'copy':
            copy_path(args.src, args.dst, overwrite=args.force)

        elif args.cmd == 'move':
            move_path(args.src, args.dst, overwrite=args.force)

        elif args.cmd == 'delete':
            confirm = input(f'Are you sure you want to delete {args.path}? [y/N]: ')
            if confirm.lower() == 'y':
                delete_path(args.path, recursive=args.recursive)

        elif args.cmd == 'rename':
            rename_path(args.src, args.dst, overwrite=args.force)

        elif args.cmd == 'compress':
            compress_path(args.src, args.out)

        elif args.cmd == 'decompress':
            decompress_path(args.zip, args.out_dir)

        elif args.cmd == 'gen-key':
            k = generate_random_key()
            print(k.hex())

        elif args.cmd == 'encrypt':
            password = args.password.encode() if args.password else getpass('Password: ').encode()
            out = encrypt_file(args.file, password, out_path=args.out)
            print(f'Encrypted -> {out}')

        elif args.cmd == 'decrypt':
            password = args.password.encode() if args.password else getpass('Password: ').encode()
            out = decrypt_file(args.file, password, out_path=args.out)
            print(f'Decrypted -> {out}')

    except Exception as e:
        logging.error(str(e))
        sys.exit(1)


if __name__ == '__main__':
    main()
