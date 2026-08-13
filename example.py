import os
import base64
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from getpass import getpass
import util
import time
import yaml
import argparse


__encoding = 'utf-8'


__default_log_level = 'debug'


__key_sizes = {
    'AES-128': 16,
    'AES-192': 24,
    'AES-256': 32,
}


__default_opts_fname = 'encryption_opts.yaml'


__min_salt_bits = 12
__max_salt_bits = 20


__min_nonce_bits = 10
__max_nonce_bits = 18


def parse_args():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        '--encrypt',
        type = str,
        default = None,
        required = False,
        help = 'data to encrypt',
    )

    parser.add_argument(
        '--decrypt',
        type = str,
        help = 'the messsage for which we will compute a digest'
    )

    parser.add_argument(
        '--encryption-opts',
        type = str,
        default = __default_opts_fname,
        required = False,
        help = 'YAML file containing encryption options. See README.md for'
            + f' details. Default: "{__default_opts_fname}".'
    )

    parser.add_argument(
        '--log-level',
        type = str,
        default = __default_log_level,
        required = False,
        help = f'Log level. {util.LOG_LEVEL_HELP_MESSAGE} Default:'
             + f' "{__default_log_level}".'
    )


    return parser.parse_args()


def validate_args(args):
    #
    # validate log level
    #
    util.set_log_level(args.log_level)


    #
    # validate encryption options YAML file
    #
    validate_yaml_file(args.encryption_opts)


def validate_yaml_file(fname):
    #
    # validate file
    #
    if not os.path.exists(fname):
        util.log_fatal(f'Encryption options file "{fname}" does not exist.')

    ext = os.path.splitext(fname)[-1]
    if ext != '.yaml' and ext != '.yml':
        util.log_fatal(
            f'Invalid file extention on options file "{fname}":'
          + f' Expected YAML file.')

    with open(fname) as f:
        try:
            opts = yaml.safe_load(f)
        except yaml.YAMLError as e:
            util.log_fatal(
                f'Invalid YAML in encryption options file "{fname}": {e}')

    #
    # Validate salt_bits
    #
    if 'salt_bits' not in opts:
        util.log_debug(
            f'Salt bits parameter not provided. Falling back on minimum salt'
          + f' bits: {__min_salt_bits}')
        opts['salt_bits'] = __min_salt_bits

    salt_bits = opts['salt_bits']
    if not isinstance(salt_bits, int):
        util.log_fatal(
            f'salt_bits "{salt_bits}" is of type "{type(salt_bits)}"'
            f' but expected integer.')

    if (salt_bits < __min_salt_bits or salt_bits > __max_salt_bits):
        util.log_fatal(
            f'Invalid value for salt_bits: {salt_bits}. Must be integer'
          + f' in range: ({__min_salt_bits}, {__max_salt_bits})')

    #
    # Validate nonce_bits
    #
    if 'nonce_bits' not in opts:
        util.log_debug(
            f'Nonce bits parameter not provided. Falling back on minimum nonce'
          + f' bits: {__min_nonce_bits}')
        opts['nonce_bits'] = __min_nonce_bits

    nonce_bits = opts['nonce_bits']
    if not isinstance(nonce_bits, int):
        util.log_fatal(
            f'nonce_bits "{nonce_bits}" is of type "{type(nonce_bits)}"'
            f' but expected integer.')

    if (nonce_bits < __min_nonce_bits or nonce_bits > __max_nonce_bits):
        util.log_fatal(
            f'Invalid value for nonce_bits: {nonce_bits}. Must be integer'
          + f' in range: ({__min_nonce_bits}, {__max_nonce_bits})')

    breakpoint()


def encrypt(data: bytes, password: str, encryption_meta: dict) -> bytes:

    salt_bits = encryption_meta['salt_bits']
    nonce_bits = encryption_meta['nonce_bits']

    salt = os.urandom(salt_bits)
    key = _derive_key(password, salt, encryption_meta)
    nonce = os.urandom(nonce_bits)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)

    return base64.b64encode(salt + nonce + ciphertext)


def decrypt(encryption_meta: dict, password: str, ) -> bytes:

    token = encryption_meta['token']

    raw = base64.b64decode(token)

    salt_bits  = encryption_meta['salt_bits']
    nonce_bits = encryption_meta['nonce_bits']

    salt       = raw[:salt_bits]
    nonce      = raw[salt_bits:salt_bits + nonce_bits]
    ciphertext = raw[salt_bits + nonce_bits:]

    key = _derive_key(password, salt, encryption_meta)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as e:
        util.log_fatal('Incorrect password.')
        return bytes()


def _derive_key(password: str, salt: bytes, encryption_meta: dict) -> bytes:

    cipher_name = encryption_meta['cipher_name']
    if cipher_name not in __key_sizes:
        util.log_fatal(
            f'unknown cipher "{cipher_name}". Recognized ciphers are:'
            + f' {",".join(__key_sizes.keys())}'
            )

    key_size = __key_sizes[cipher_name]
    nbits    = encryption_meta['nbits']
    r        = encryption_meta['r']
    p        = encryption_meta['p']


    kdf = Scrypt(salt = salt, length = key_size, n = 2**nbits, r = r, p = p)
    util.log_debug(f'Deriving key with n = 2^{nbits}, r = {r}, p = {p}...')
    start = time.time()
    key = kdf.derive(password.encode())
    dur = time.time() - start
    util.log_debug(f'Done. took: {dur:.2f} s')
    return key


def main() -> None:
    args = parse_args()
    validate_args(args)

    util.set_log_level(args.log_level)

    opts = load_encryption_options(args.opts_fname)

    # the password stays in your head. You never write it down ANYWHERE.
    password = getpass('Enter password: ')

    decrypted = decrypt(encryption_meta, password)

    util.log_info(f'Password has been copied to clipboard.')
    pyperclip.copy(decrypted.decode(__encoding))

    delay_clear_clipboard()


if __name__ == '__main__':
    main()
