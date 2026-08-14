## Overview

This is a simple script to encrypt and decrypt data using a password.

The encryption algorithm used is [AES-GCM ("Galois/Counter Mode")](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), which is a special mode of AES that produces an authentication tag alongside a ciphertext. An authorized reader of sensitive data can determine, at the moment of decryption, whether the ciphertext was modified by an attaker or corrupted.

AES-GCM belongs to a class of algorithms knowns as "Authenticated encryption with associated data" or AEAD.

With AES, we use a 128-bit, 192-bit, or 256-bit key. We don't want the a human to use a password as a key, because it's unlikely that the password will have the maximum allowable entropy; the password was not plucked with uniform probability from the entire key space. So we add another step: a [Key Derivation Function (KDF)](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-132.pdf).

KDFs derive secret keys from a password. This project uses [the "Scrypt" KDF algorithm](https://www.bsdcan.org/2009/schedule/attachments/87_scrypt.pdf), published Colin Percival in 2009. Specification for Scrypt appears in [RFC 7914](https://datatracker.ietf.org/doc/html/rfc7914).

The benefit of Scrypt is that is can be tuned to be hard in both time and space. With the right parameters, a single decryption can be forced to require 2 GiB of memory and 10 seconds of time on a modest laptop CPU. The memory hardness is the key advantage. In 2026, a GPU may have thousands of cores but maximum VRAM of 24 GiB, limiting a brute force attacker to 12 parallel threads per GPU. 

## Setup

### Required

1. Python >= 3.8
2. `pip`. to download `pip`, download the `get_pip.py` script from: [pip.pypa.io/en/stable/installation](https://pip.pypa.io/en/stable/installation/) and run `python get_pip.py`
3. Install dependencies (recommended: install `pew` and run `pip install` from inside a `pew` environment, to avoid module conflicts. See below for instructions):

Regardless of whether you choose to use `pew`, the next step is to install dependencies:

```bash
pip install -r requirements.txt
```

### Recommended

Create a new virtual environment, to avoid collisions with module versions:

```bash
pip install pew
pew new aead_kdf
```

The `pew new` command creates a new python virtual environment and launches it. To verify creation, run `pew show`. If you've successfully launched the virtual env, you'll see something like: 
```bash
> pew show
aead_crypto: Python 3.13.14
```

If you are **not** inside a pew environment, you'll see: 

```bash
> pew show
pew show [env]
```

Other key commands:
1. To exit a pew environment, simply type `exit`. 
2. To list all existing environments, `pew ls`
3. To launch a virtual environment from outside, `pew workon ENV_NAME`

The benefit of `pew` is that you can safely install packages from scratch and not worry about a version conflict. Without `pew`, you're installing dependencies to your entire user space (or perhaps system-wide, depending on your configuration)


## Configuration

Modify the following parameters in `encryption_opts.yaml`: 

- `cipher_name`: AES-128, AES-192, or AES-256

- `nbits`: Integer between 14 and 24

`nbits` determines the parameter `n=2**nbits`. Total memory consumed will be: `2**nbits` KiB. Doubling `n` (incrementing `nbits` by 1) doubles the encryption/decryption time.

## Example

### Encrypting data

```bash
python example.py --encrypt message.txt
```

You will be prompted for a password.

This will create a new file `message.txt.encrypted` containing ciphertext (as well as the parameters used to encrypt the data. This allows the encrypted file to be transmitted as a single unit, without the eventual decrypter having to know which encryption parameters were used).

### Decrypting data

```bash
python example.py --decrypt message.txt.encrypted
```

Again, you will be prompted for a password. Enter the same password you used to encrypt the original message.

This will create a new file `message.txt.decrypted` containing ciphertext