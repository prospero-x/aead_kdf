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


#      As of August 2026, AES-128 is perfeclty safe and not even close to being
# obsolete. The only forseeable attack over the next 5 years is quantum
# computing: Grover's algorithm gives quadratic speed-up, so AES-128 tumbles
# down to 64-bit security, which is a bit too close for comfort.
__default_cipher = 'AES-128'
__key_sizes = {
    'AES-128': 16,
    'AES-192': 24,
    'AES-256': 32,
}


__default_opts_fname = 'encryption_opts.yaml'


#      For password-based KDFs, Section 5.1 NIST SP 800-132 (2010)
# https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-132.pdf
# specifies that the salt must be at least 128 bits.
#
# The purpose of salts is anti-precomputation (same password leads to different
# key) to avoid an attacker amortizing work across targets.
__salt_bytes = 16


#      Generally, for AES-GCM, we want the nonce to be 96 bits. Unlike CBC
# mode, GCM mode does not require that the nonce be unpredictable. Just unique.
#
#      Section 5.2.1.1 of NIST SP 800-38D (2007)
# https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf
# specifies:
#
#   "For IVs, it is recommended that implementations restrict support to
#    the length of 96 bits, to promote interoperability, efficiency, and
#    simplicity of design."
#
#      Beyond this recommendation, Section 8.2 of the same documentation states
# that when generating the nonce randomly, 96 bits is the absolute minimum.
#
#      The perfect method for nonce generation is a deterministic method with
# size 96 bits. In that case, Section 8.3 of the above NIST document explains
# that there is no maximum number of encryption invocations using the same key.
#
#      However, in practice it is difficult to ensure no repeats with
# deterministic nonce generation. Therefore, we use a random-bit generator
# (RGB). In that case, to ensure that sufficiently low probability of using
# the same (nonce, key) pair on distinct inputs, we assume that the maximum
# number of invocations (encryptions)is 2**32 (using the same key) before we
# encounter a collision (birthday problem). This 2**32 ceiling comes from
# plugging 96-bits into the birthday problem formula, and imposing an acceptable
# probability of collision at or below 2**-32. This acceptable probability
# of 2**-32 was a judgement call made when the NIST specification was defined.
__nonce_bytes = 12


#      nbits: the "scrypt" KDF algorithm (RFC 7914) takes a parameter "n" which
# must be a power of 2. Total memory consumption for a single
# encryption/decryption event equals 128*r*n bytes. e.g. n = 2**21 and r=8
# and p=1 means each password guess requires 2 GiB RAM for each independent
# password guess. This significantly limits brute force attacks where an
# attacker has massive parallel compute power but limited memory resources
# (100,000 parallel threads requires a total of 200 TiB of RAM).
#
#      nbits also determines computational hardness. Doubling "n" doubles the
# computational work, and therefore time, to derive the key.
#
#      E.g. on a SnapdragonX - X126100 with 8 cores, 8 threads, 2.96 GHz
# clockspeed, n = 21, r = 8, p = 1, key derivation takes approx. 10 seconds.
__min_nbits = 14
__max_nbits = 24


#      r: the "scrypt" KDF algorithm (RFC 7914) takes a takes a parameter "r"
# which determines the internal block size used by the KDF. Each ROMix step
# moves a block of size 128*r bytes. Total memory consumption equals 128*r*n
# bytes. This means to achieve memory-hardness, we could either crank up "r" or
# "n". In practice, we need to scale up "n" because that determines the
# overall computational work: the long sequential chain of N dependent
# iterations that can't be parallelized or memory-traded. Therefore, we need
# N to be a large power of two, in the range (2**17,2**22). Given that, we would
# quickly run out of memory if we made "r" anything large.
#
# In RFC 7914 (written in 2016), the author Colin Percival writes:
#
#      "At the current time, r=8 and p=1 appears to yield good
#       results, but as memory latency and CPU parallelism increase,
#       it is likely that the optimum values for both r and p will
#       increase."
#
#      For these reasons, we hard-code "r" to be 8 bytes here.
__r = 8

#      p: parallelization factor. Runs "p" copies of the same algorithm. This
# reuses the same memory buffer, and runs the same algorith "p" times serially.
# "p" is therefore an additional knob on computational hardness after hitting
# your memory ceiling.
#
#      On a device with unlimited memory and "p" perfectly parallel workers,
# key derivation will take roughly the same amount of time (minus context-
# switching overhead) as it would if p = 1.
#
#      Note that the word "perfectly" above is doing a lot of work. My
# SnapdragonX X126100 has 8 cores and 8 threads. Setting "p" to 6 takes ~4.9x
# longer than setting p = 1, and setting "p" to 8 takes ~6.5x longer than
# setting p = 1. These represent genuine speed-ups (better than 6x and 8x
# longer, respectively), but they're a far cry away from "the same time as p=1".

#      Why don't I get perfect speed up for p values up to and including 8?
# Despite my 8 cores, my L3 cache is small. The memory bus is getting
# saturated, but it's got small bandwidth on my CPU. So 8 cores does NOT mean 8
# perfectly parallel workers. Overhead is still a thing.
#
#      Take-home lesson: Set "p" to 1, 2, or 3. Crank up "n" for increased
# computational and memory hardness.
__p = 1


def parse_args():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        '--encrypt',
        type = str,
        default = None,
        required = False,
        help = 'file containing data to encrypt',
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
    # validate log level. util.py already throws error for unrecognized/invalid
    # levels.
    #
    util.set_log_level(args.log_level)

    #
    # validate --encrypt and --decrypt parameters
    #
    if args.encrypt is None and args.decrypt is None:
        util.log_fatal(
            'Must provide exactly one of the following flags: --encrypt OR'
          + ' --decrypt.')

    if args.encrypt is not None and args.decrypt is not None:
        util.log_fatal(
            'Cannot provide both --encrypt and --decrypt. Please choose one.')

    if args.encrypt is not None and not os.path.exists(args.encrypt):
            util.log_fatal(f'File to encrypt: "{args.encrypt}" does not exist.')

    if args.decrypt is not None and not os.path.exists(args.decrypt):
            util.log_fatal(f'File to decrypt: "{args.decrypt}" does not exist.')

    #
    # validate encryption options YAML file
    #
    encryption_opts = None
    if args.encrypt is not None:
        # We only require an encryption options file if we're encrypting.
        # If we're *decrypting* a file, we want to glean all the relevant
        # parameters (n, cipher_name, etc) directly from the encrypted file.
        #
        # This allows us to pass around the encrypted file as a single package
        # without worrying about sending the encryption parameters along with
        # it.
        encryption_opts = validate_yaml_file(args.encryption_opts)
    return encryption_opts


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

    opts = load_yaml_file(
        fname,
        error_msg = f'Invalid YAML in encryption options file "{fname}"')

    #
    # Validate cipher
    #
    if 'cipher_name' not in opts:
        util.log_debug(
            f'cipher_name option not found in options file "{fname}". Falling'
          + f' back on default: {__default_cipher}')
        opts['cipher_name'] = __default_cipher

    cipher_name = opts['cipher_name']
    if cipher_name not in __key_sizes:
        util.log_fatal(
            f'unknown cipher "{cipher_name}". Recognized ciphers are:'
            + f' {",".join(__key_sizes.keys())}'
            )

    #
    # Validate "n" parameter
    #
    if 'nbits' not in opts:
        util.log_debug(
            f'nbits option not found in options file "{fname}". Falling back'
          + f' on min_nbit value of: {__min_nbits}. With r={__r} and p={__p},'
          + f' this will require: {128*2**__min_nbits*__r/1024/1024} MiB of RAM'
          + f' per encryption/decryption (128*n*r bytes).'
        )
        opts['nbits'] = __min_nbits

    nbits = opts['nbits']

    if not isinstance(nbits, int):
        util.log_fatal(
            f'Invalid type for "nbits": {type(nbits)} (value provided:'
          + f' "{nbits}"). Must be an integer.'
        )

    if nbits < __min_nbits:
        util.log_fatal(
            f'Your value for nbits: {nbits} is too low.\n\nDecryption attempts'
          + f' will only cost {128*2**nbits*__r/1024/1024:.0f} MiB, which is'
          + f' insufficiently hard for an attacker. Decryption will also take'
          + f' a trivial amount of time, making brute-force attacks easier.\n\n'
          + f'Allowed values for "nbits" are in range:'
          + f' [{__min_nbits},{__max_nbits}].'
        )

    if nbits > __max_nbits:
        RAM_GiB = 128*2**nbits*__r/1024/1024/1024
        util.log_fatal(
            f'Your value for nbits: {nbits} is too high.\n\nDecryption by'
          + f' authorized users will cost {RAM_GiB:.0f} GiB of RAM. "n" also'
          + f' determines the total time for encryption as well as for'
          + f' decryption, and n=2**{nbits} will take too long.\n\n'
          + f'Allowed values for "nbits" are in range:'
          + f' [{__min_nbits},{__max_nbits}].'
        )

    return opts


def load_yaml_file(fname, error_msg = None):
    error_msg = error_msg or f'Invalid YAML file "{fname}"'
    with open(fname) as f:
        try:
            return yaml.safe_load(f)
        except yaml.YAMLError as e:
            util.log_fatal(f'{error_msg}: {e}')


def encrypt(data: bytes, password: str, encryption_opts: dict) -> bytes:

    salt = os.urandom(__salt_bytes)
    key = _derive_key(password, salt, encryption_opts)
    nonce = os.urandom(__nonce_bytes)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)

    return base64.b64encode(salt + nonce + ciphertext)


def decrypt(encryption_opts: dict, password: str, ) -> bytes:

    token = encryption_opts['token']

    raw = base64.b64decode(token)

    salt       = raw[:__salt_bytes]
    nonce      = raw[__salt_bytes:__salt_bytes + __nonce_bytes]
    ciphertext = raw[__salt_bytes + __nonce_bytes:]

    key = _derive_key(password, salt, encryption_opts)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as e:
        util.log_fatal('Incorrect password.')
        return bytes()


def _derive_key(password: str, salt: bytes, encryption_opts: dict) -> bytes:

    cipher_name = encryption_opts['cipher_name']

    key_size = __key_sizes[cipher_name]
    nbits    = encryption_opts['nbits']


    kdf = Scrypt(salt = salt, length = key_size, n = 2**nbits, r=__r, p=__p)

    RAM_MiB = 128*2**nbits*__r / 1024 / 1024
    util.log_info(
        f'Deriving key with n = 2^{nbits}, r = {__r}, p = {__p}\n(will consume'
      + f' {RAM_MiB:.2F} MiB memory)...')
    start = time.time()
    key = kdf.derive(password.encode())
    dur = time.time() - start
    util.log_debug(f'Done. took: {dur:.2f} s')
    return key


def write_ciphertext_to_file(token, encryption_opts, plaintext_fname):

    # save nbits, r, p, and cipher_name (key length) alongside
    # token so that users can deduce these parameters directly from
    # the encrypted data when decrypting.
    #
    # "token" is a concatenation of: salt, nonce, ciphertext, and GCM auth tag
    out_data = {
        'nbits': encryption_opts['nbits'],
        'r': __r,
        'p': __p,
        'cipher_name': encryption_opts['cipher_name'],

        # token will be saved to the file as binary, but that's OK.
        # it will appear in the file with the prefix "!!binary"
        'token': token,
    }
    out_fname = plaintext_fname + '.encrypted'
    util.log_info(f'Saving encrypted ciphertext to "{out_fname}"...')
    with open(out_fname, 'w') as f:
        yaml.dump(out_data, f)


def write_plaintext_to_file(plaintext, encrypted_fname):
    out_fname_base = os.path.splitext(encrypted_fname)[0]
    out_fname = out_fname_base + '.decrypted'
    util.log_info(f'Saving decrypted plaintext to "{out_fname}"...')
    with open(out_fname, 'w') as f:
        f.write(plaintext)


def main() -> None:
    args = parse_args()
    encryption_opts = validate_args(args)

    util.set_log_level(args.log_level)

    # the password stays in your head. You never write it down ANYWHERE.
    password = getpass('Enter password: ')

    file_to_encrypt = args.encrypt
    if file_to_encrypt is not None:
        with open(file_to_encrypt, 'r') as f:
            plaintext = f.read()

        token = encrypt(plaintext.encode(__encoding), password, encryption_opts)

        write_ciphertext_to_file(token, encryption_opts, file_to_encrypt)
    else:
        file_to_decrypt = args.decrypt
        encrypted_data = load_yaml_file(file_to_decrypt)

        decrypted = decrypt(encrypted_data, password)

        write_plaintext_to_file(decrypted.decode(__encoding), file_to_decrypt)


if __name__ == '__main__':
    main()
