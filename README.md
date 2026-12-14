# KDBI_PQ_Encryption

Version 1.1.0 · MIT · Python research prototype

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

## Reproduce the 172-profile experiment

Version 1.1.0 adds 60 executable cases to the original 112. The command-line file example still uses AES-256-GCM. The other profiles are small laboratory exercises. Many are obsolete, simplified, or unsafe for real information. Never use the laboratory to protect user data. The Python driver verifies both the recovered ciphertext and the recovered message.

### Setup on Windows 11 x64

Use a clean checkout. The full test uses 64-bit Python 3.12, a 64-bit JDK 21, Node.js 24 and the MSYS2 UCRT64 GCC/G++ toolchain (tested with 16.1.0). Put node, gcc, g++ and javac on PATH. Set JAVA_HOME to the JDK directory. A JRE alone may lack javac. An internet connection is required for setup. Use a short project path such as C:\\lab\\kdbi.

After the quick-start installation, run these commands from the repository root.

```powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r laboratory.txt
$env:JAVA_HOME = Split-Path (Split-Path (Get-Command javac).Source)
$env:BC_JAR = Join-Path $env:TEMP 'bcprov-jdk18on-1.83.jar'
Invoke-WebRequest 'https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.83/bcprov-jdk18on-1.83.jar' -OutFile $env:BC_JAR
& $py build_lab.py
& $py lab.py
& $py check_profiles.py
```

The builder downloads source from the 16 upstream repositories in [sources.json](sources.json). It checks SHA-256 digests and compiles C/C++ in a local .lab directory. Inspect the manifest and adapters before running them. External projects retain their original licences. The MIT licence applies to this project's own code. No vendor binaries, keys or private documents belong in the repository. Run the builder in a fresh checkout after changing versions. The Java adapter checks the Bouncy Castle JAR digest before starting the JVM. Run the lab serially because some reference ciphers have global state.

| Command with the virtual environment active | Expected result |
| --- | --- |
| python -m unittest -v | Six core tests |
| python lab.py --scope base | 112 original profiles, no extended build needed |
| python lab.py --scope new | 60 additional profiles |
| python lab.py | 172 tested profiles, 0 not selected |
| python check_profiles.py | 42 known answers across 41 profiles, 60 paired recovery checks, six algebra checks and 20 rejected modifications |
| python measure.py | Seven rows from 121 random base objects |

The profile tests stop at the first failure. The extension contains 32 native adapters, 16 cases dispatched through Node.js, three external Python cases and nine local Python examples. The registry [profiles.csv](profiles.csv) records IDs, modules, parameters, introduction version and counts of additional vectors. The test records in [vectors.json](vectors.json) use public example values. The vector count excludes the six original unit tests. The replayed vectors include two Phelix cases and one reference case for each of 40 other profiles. For A5/3 and A5/4 the reference check covers the masked 114-bit downlink keystream. The round trip uses 14 complete bytes. The default fixture is 32 bytes. Enigma and the earlier classical ciphers use prepared text. Niederreiter uses seven symbols.

The 60 paired checks regenerate two contexts of base encryption parameters per profile and recover both messages. Enigma has a fixed laboratory configuration. Niederreiter has a tiny permutation space. The remaining 58 cases also require distinct ciphertexts across the pair. The additional tamper checks change the first and last byte separately in the ten new authenticated modes. The script does not benchmark speed or establish security, conformance or independent interoperability.

### Research scope and provenance

- [FELICS](https://github.com/cryptolu/FELICS), [lightweight-crypto](https://github.com/rweather/lightweight-crypto), [skinny-c](https://github.com/rweather/skinny-c), [SUPERCOP](https://github.com/jedisct1/supercop), [CryptoStreams](https://github.com/crocs-muni/CryptoStreams), [CryptoMobile](https://github.com/mitshell/CryptoMobile), [LibTomCrypt](https://github.com/libtom/libtomcrypt) and the other C sources are selected by build_lab.py. Compatibility changes address header declarations, missing harness headers, duplicate functions and compiler modes. Windows word sizes and byte ordering matter.
- [Cryptopunk](https://github.com/Jither/cryptopunk) supplies selected ECMAScript transforms. Python prepares relative imports and invokes the provider via standard input. A5/3 and A5/4 use the KGCORE recurrence with KASUMI, as in [libosmocore](https://github.com/osmocom/libosmocore/blob/d6cc54d83f7663b8828231a54b5f50600b56837f/tests/a5/a5_test.c). Magma uses the ordering in [RFC 8891](https://www.rfc-editor.org/rfc/rfc8891).
- The extension loads CRAFT, QARMA64 and AES-PMAC-SIV from pinned Python sources. The builder omits the QARMA Python 2 demonstration and removes an obsolete type-only import in PMAC.
- The local historical examples implement [MICKEY 2.0](https://doi.org/10.3390/sym12010032), [Phelix](https://www.schneier.com/wp-content/uploads/2016/02/paper-phelix.pdf) and experimental SAFER++ using the [NESSIE design](https://pure.royalholloway.ac.uk/ws/files/47494191/NESSIE_Bookv015.pdf) and the [linear transform in section III.9.1.3](https://citeseerx.ist.psu.edu/document?doi=af0d88dc248457d32ba9d99ae18260db26c3ed2f&repid=rep1&type=pdf). SAFER++ and MICKEY 2.0 have round-trip checks only in this release.
- The six algebra cases illustrate Chor–Rivest, LUC, McEliece, the Naccache–Stern knapsack, Niederreiter and NTRUEncrypt with small parameters. The two coding examples use Hamming(7,4). They do not implement a production Goppa-code system. The NTRU example uses 11 coefficients. Some fixtures retain keys, IVs and parameters in memory. They do not define interchangeable file formats.
- Public test pairs support regression testing. Some derive from the same upstream provider as the algorithm. No substantial security conclusion follows from a successful round trip. Missing providers cause errors and never fall back to another cipher.



## Limits and maintenance

This code has no independent security audit. The bit operations do not establish confidentiality. Length and context fingerprints are visible. Python schedules are variable-time and memory-intensive. The envelope does not provide sender signatures, replay prevention, key distribution or key erasure. Use an external generation registry. The prototype does not establish FIPS validation or interoperability. Report reproducible issues without sending keys or private records.

For updates, clone the repository, create a branch, change the source, run the unit tests and the affected experiments, inspect the staged diff, then push the branch and open a pull request. Keep published version tags immutable.

