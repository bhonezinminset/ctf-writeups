# Crumb Trail | TUCTF 2026

The challenge mentioned an encryption service with debug logging enabled. I extracted the archive and checked the log first.

```bash
unzip logged.zip
cd logged
ls -al
file *
cat debug.log
```

The ZIP had a 56-byte `debug.log` and a 32-byte `flag.enc`. The entire log was one line.

```text
AES(TESTTESTTESTTEST)=0f04be8032d87f4b4084e12b2c82300c
```

`TESTTESTTESTTEST` is exactly 16 bytes. The hex on the right is 32 digits, so it also represents 16 bytes. I had a full plaintext block and its encrypted output. That gave me a quick test for a key guess. Encrypt `TESTTESTTESTTEST` with the candidate key and check whether the result matches the log.

I started with AES-128-ECB and an all-zero key to see what the check looked like in OpenSSL. The log pointed to AES. The key size and mode were guesses at this point. All three AES key sizes use the same 16-byte block size.

```bash
printf '%s' 'TESTTESTTESTTEST' |
  openssl enc -aes-128-ecb -K 00000000000000000000000000000000 -nopad |
  xxd -p
```

```text
69041c96ac9981ac2813cccf2995c981
```

That hex differs from the logged ciphertext, so this particular key and mode combination was out. `printf '%s'` sends the 16 bytes without a newline. `-nopad` keeps the result to one block, and `xxd -p` formats it as hex so I can compare it with the log.

The two files had the same modification time. I checked the exact Unix timestamp to see whether it could have been used to make the key.

```bash
stat -c '%n %Y' debug.log flag.enc
```

```text
debug.log 1795946321
flag.enc 1795946321
```

I tried hashing the timestamp as text with SHA-256 and using the first 16 bytes as the AES key. SHA-256 was a guess too. The log gave me a way to check a key. I still had to come up with a way the service might have generated it. `sha256sum` prints the digest in hex, so `cut -c1-32` takes the 32 hex digits I need for a 16-byte key.

```bash
key=$(printf '%s' "$(stat -c '%Y' debug.log)" | sha256sum | cut -c1-32)
printf '%s\n' "$key"
printf '%s' 'TESTTESTTESTTEST' |
  openssl enc -aes-128-ecb -K "$key" -nopad |
  xxd -p
```

```text
e9e6cb165a9fbc6b827758ccecfdaa75
480b39afd8f1463fda04d46dc8a9e781
```

The first line is the candidate **key**, printed by `printf`. The second is the **ciphertext**, printed in hex by `xxd`. The second line is the one to compare with `debug.log`. It differed, so I moved on from this timestamp-derived key.

The next guess was a short numeric string. Six digits gave me a search space of a million inputs, from `000000` to `999999`. I tried `000000` by hand first, using the same SHA-256 derivation.

```bash
pin=000000
key=$(printf '%s' "$pin" | sha256sum | cut -c1-32)
printf '%s' 'TESTTESTTESTTEST' |
  openssl enc -aes-128-ecb -K "$key" -nopad |
  xxd -p
```

```text
929856d806f9a295503bccb3b0f0b34e
```

That one missed too. The Python loop repeats the same check offline. `:06d` is important because the leading zeroes are part of the string being hashed. For example, guess `42` becomes `000042`.

```python
from hashlib import sha256

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

plaintext = b"TESTTESTTESTTEST"
expected = bytes.fromhex("0f04be8032d87f4b4084e12b2c82300c")

for number in range(1_000_000):
    pin = f"{number:06d}"
    key = sha256(pin.encode("ascii")).digest()[:16]
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    if ciphertext == expected:
        print(pin)
        break
```

The search returned **`482143`**.

I took `482143` back to OpenSSL and ran the same check I'd used for the timestamp.

```bash
pin=482143
key=$(printf '%s' "$pin" | sha256sum | cut -c1-32)
printf '%s\n' "$key"
printf '%s' 'TESTTESTTESTTEST' |
  openssl enc -aes-128-ecb -K "$key" -nopad |
  xxd -p
```

```text
51e9f0091724d432ed4980b7e5f152b8
0f04be8032d87f4b4084e12b2c82300c
```

This time the second line matched the log exactly. I used the key from the first line to decrypt `flag.enc`. OpenSSL removed the PKCS#7 padding during decryption.

```bash
openssl enc -d -aes-128-ecb -K "$key" -in flag.enc
```

```text
TUCTF{H0p3_y0u_l1ke_d3bug_P13}
```

The log made each guess easy to verify offline. The six-digit input kept the search small. Even after hashing it into a 16-byte key, there were at most a million possible keys to try.
