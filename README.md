# KDBI_PQ_Encryption

Version 1.0.0 · MIT · Python research prototype

This package wraps a complete ciphertext object after encryption. Recovery authenticates the envelope, reconstructs the original bytes and leaves plaintext validation to the base decryptor. ML-KEM-768 supplies a per-object shared secret. Each endpoint also needs three distinct 32-byte role keys. No key is distributed with this repository.

## Quick start on Windows

Use 64-bit CPython 3.12 with a supported cryptography wheel. In PowerShell, open the repository folder. Use a new, private local directory for the demonstration. Use only disposable data.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v
$demo = Join-Path $env:TEMP ("kdbi-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo
Set-Content "$demo\input.txt" "Example record"
.\.venv\Scripts\python.exe demo.py init "$demo\vault"
.\.venv\Scripts\python.exe demo.py seal "$demo\vault" "$demo\input.txt" "$demo\record.kdbi" --id archive-7 --generation 1
.\.venv\Scripts\python.exe demo.py open "$demo\vault" "$demo\record.kdbi" "$demo\restored.txt" --id archive-7 --generation 1
(Get-FileHash "$demo\input.txt").Hash -eq (Get-FileHash "$demo\restored.txt").Hash
```

The comparison should print True. An existing output path causes an error. A different identity, generation or key must fail before the output is created. The local vault stores an unencrypted PKCS#8 private key, a public key, an AES key and three role keys together for convenience. Protect it with OS access controls. Never commit it. Loss of any required secret prevents recovery. Delete the disposable test directory after the experiment.

## API and format

```python
import kdbi as k
sk = k.MLKEM768PrivateKey.generate()
pk = sk.public_key()
roles = k.new_roles()
ctx = k.context(pk, "opaque-v1", "record-7", 1)
base = bytes(range(32))  # synthetic stand-in for a complete encrypted object
blob = k.wrap(base, pk, roles, ctx)
assert k.unwrap(blob, sk, roles, ctx) == base
```

Supply an authenticated recipient key and trusted context externally. The context digest covers the literal KDBI3 context followed by length-prefixed suite, raw SHA-256 public-key digest, object ID, generation, index and count. Text is UTF-8, counters are unsigned 64-bit big-endian and lengths are unsigned 32-bit big-endian. Default index and count are 0 and 1.

The v3 envelope stores a 70-byte header, 1088-byte encapsulation, MSB-first payload with zero alignment and 32-byte HMAC. The header contains KDBI, version 3, suite 3, a 16-byte nonce, original and expanded bit counts and the context digest. Stage D starts ChaCha20 at counter zero with a zero nonce under a fresh derived key. The receiver checks the tag, context and alignment before reversing D, C, B and A. A maximum of 16 + input bytes HMAC blocks per schedule, 127 consecutive zeros, 2n + 128 payload bits and three sender attempts bounds processing.

The API accepts 1 to 1,048,576 base bytes. The AES-256-GCM demo accepts 0 to 1,048,548 plaintext bytes and authenticates the context as associated data. It stores a 12-byte random IV and a 16-byte tag with the ciphertext. Use a new demo vault for each experiment.

## Reproduce the study

Run `python measure.py` inside the environment to check size and recovery at seven lengths. Expect different lengths because each trial uses fresh randomness. The study ran on Windows 11, CPython 3.12.14, cryptography 50.0.2 and its OpenSSL 4.0.3 backend.

For the optional profile laboratory, install a 64-bit JDK 21, set JAVA_HOME to its directory and run the following in PowerShell. The Java provider is a separate dependency under its own licence.

```powershell
.\.venv\Scripts\python.exe -m pip install -r laboratory.txt
$env:BC_JAR = Join-Path $env:TEMP 'bcprov-jdk18on-1.83.jar'
Invoke-WebRequest 'https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.83/bcprov-jdk18on-1.83.jar' -OutFile $env:BC_JAR
.\.venv\Scripts\python.exe lab.py
```

The adapter checks the JAR SHA-256 before starting the JVM. Expected summary is **112 tested profiles, 60 catalogue only**. The registry in profiles.csv maps all 172 IDs to their status. Each active fixture checks ciphertext equality and plaintext recovery for one message. Generic names may share an implementation. The laboratory uses 51 Java-backed adapters, 22 historical fixtures, 12 public-key examples, five lightweight examples and 22 other Python-dispatched cases. Some fixtures retain parameters in memory. They are not portable file formats. In particular, the educational group examples omit security checks, use small or simplified parameters and must never process real secrets. The classical examples assume a prepared alphabet and length. No fallback cipher is used for missing IDs.

## Limits and maintenance

This code has no independent security audit. The bit operations do not establish confidentiality. Length and context fingerprints are visible. Python schedules are variable-time and memory-intensive. The envelope does not provide sender signatures, replay prevention, key distribution or key erasure. Use an external generation registry. The prototype does not establish FIPS validation or interoperability. Report reproducible issues without sending keys or private records.

For updates, clone the repository, create a branch, change the source, run the unit tests and the affected experiments, inspect the staged diff, then push the branch and open a pull request. Keep published version tags immutable.

