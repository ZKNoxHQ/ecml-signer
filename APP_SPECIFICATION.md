# Technical Specification

## About

This documentation describes the APDU messages interface to communicate with the ECML-Signer application.

The application covers the following functionalities :

- Sign a 32-byte hash or an ERC-4337 UserOperation with ECDSA and ML-DSA at once (hybrid signature)
- Generate an ML-DSA key (ML-DSA-44 or ML-DSA-65) from a BIP 32 path, export its public key, sign with it
- Get a public address given a BIP 32 path
- Sign a basic transaction given a BIP 32 path and raw transaction
- Sign a token transaction given a BIP 32 path, token address, and raw transaction
- Provide dynamic token metadata via CAL (Crypto Asset List) signed descriptors
- Retrieve the app version
- Retrieve the app name

The application interface can be accessed over HID or BLE

## APDUs

### INSTRUCTION INDEX

Every instruction the dispatcher accepts, with `CLA = 0xE0`. This table is the
authoritative list; it must stay in step with `InsType` in `src/types.h`.

| INS | Name | Purpose | Availability |
|---|---|---|---|
| `0x03` | `GET_VERSION` | application version | always |
| `0x04` | `GET_APP_NAME` | application name | always |
| `0x05` | `GET_PUBLIC_KEY` | secp256k1 public key of a BIP32 path | always |
| `0x06` | `SIGN_TX` | sign a serialized transaction | always |
| `0x07` | `SIGN_TOKEN_TX` | sign a token transfer | always |
| `0x08` | `SIGN_TX_MLDSA` | sign a transaction with an ML-DSA key | always (not Nano X, see below) |
| `0x0A` | `DUMMY` | echo `cdata`, I/O smoke test | **test builds only** |
| `0x0B` | `SAMPLE_IN_BALL` | raw ML-DSA SampleInBall over host input | **test builds only** |
| `0x0C` | `KEYGEN_DILITHIUM_CORE` | ML-DSA keygen from a host-supplied seed | **test builds only** |
| `0x0D` | `SET_SETTING` | write an NVM setting (P1 = id, P2 = value) | **test builds only** |
| `0x0F` | `SIGN_DILITHIUM` | ML-DSA sign of a loaded payload (3-step) | blind signing |
| `0x11` | `KEYGEN_DILITHIUM` | ML-DSA keygen from a BIP32 path | always |
| `0x12` | `GET_SIG_CHUNK` | fetch a slice of the stored signature | always |
| `0x13` | `GET_PK_CHUNK` | fetch a slice of the stored public key | always |
| `0x15` | `ECDSA_SIGN_HASH` | sign a bare 32-byte hash with secp256k1 | blind signing |
| `0x16` | `HYBRID_SIGN_HASH` | sign a hash with ECDSA **and** ML-DSA | blind signing |
| `0x17` | `HYBRID_SIGN_USEROP` | hybrid clear-sign of an ERC-4337 v0.7 UserOp | always for a native or ERC-20 transfer; otherwise blind signing (see below) |
| `0x22` | `PROVIDE_TOKEN_INFO` | provide dynamic token info (CAL TLV) | always |

Any other INS returns `SWO_INVALID_INS`.

#### Test-only instructions

`0x0A`, `0x0B`, `0x0C` and `0x0D` are compiled in only when the app is built with
`DEBUG=1` or `TEST_INS=1` (`HAVE_TEST_INS`). On a production build they are
absent from the binary and answer `SWO_INVALID_INS` like any unknown INS.
`0x0C` is the reason for the gate: it runs key generation from a seed chosen by
the host, which must never be reachable on a device holding real funds. The
`tests/standalone` suite needs these instructions (NIST ACVP vectors, primitive
determinism, and `SET_SETTING` to reach a known settings state), so it requires
a `TEST_INS=1` build.

`SET_SETTING` takes `P1` = setting id (`0x00` = blind signing), `P2` = value
(`0x00` off, `0x01` on) and no data; anything else is `SWO_INCORRECT_P1_P2` or
`SWO_WRONG_DATA_LENGTH`. It deliberately bypasses the Settings UI, whose own
path is covered by `tests/standalone/test_blind_signing.py`.

#### Blind signing

Instructions marked *blind signing* sign bytes whose meaning the review screen
cannot represent: a bare 32-byte digest (`0x15`, `0x16`), an opaque payload
shown only as a hex preview (`0x0F`), or a UserOp the device cannot
clear-sign (`0x17`, see below). They are refused with
`SW_BLIND_SIGNING_DISABLED` (`0xB00A`) unless the user has turned **Blind
signing** on in the app Settings. The setting is stored in NVM
(`internal_storage_t.blind_signing_allowed`), defaults to **off** on a fresh
install, and enabling it requires confirming a warning screen. The device never
downgrades a clear-signed review to a blind one on its own.

`HYBRID_SIGN_USEROP` clear-signs exactly two shapes of `callData`, both a
canonically ABI-encoded `execute(address dest, uint256 value, bytes data)`
(selector `0xb61d27f6`, `data` offset `0x60`, zero address and padding bytes,
nothing trailing):

| Inner `data` | Shown as |
|---|---|
| empty | native transfer: **To** = `dest`, **Value (wei)** = `value` |
| `transfer(address to, uint256 amount)` (selector `0xa9059cbb`, exactly 68 bytes), with `value == 0` | ERC-20 transfer: **Token** = `dest`, **To** = `to`, **Amount (base units)** = `amount` |

Everything else is blind signing: `callData` withheld (`Lc = 0` on `P1 = 0x03`),
another outer call (`executeBatch`, ...), any other inner call (`approve`, a
swap, ...), a transfer that also sends native value, or a non-canonical
encoding. Its review shows only the userOpHash. The device has no token
metadata for these chains, so ERC-20 amounts are shown in base units next to
the token contract, never with a guessed ticker or decimals. Amounts, values
and the chain ID are shown in full as decimal integers.

### ML-DSA PARAMETER SET (P2)

Every ML-DSA instruction takes the parameter set in **P2**:

| P2 | Parameter set | pk | signature | c~ | tau | omega |
|----|---------------|----|-----------|----|-----|-------|
| `0x00` | ML-DSA-44 (FIPS 204, category 2) | 1312 B | 2420 B | 32 B | 39 | 80 |
| `0x01` | ML-DSA-65 (FIPS 204, category 3) | 1952 B | 3309 B | 48 B | 49 | 55 |

Any other value returns `SWO_INCORRECT_P1_P2`. `0x00` is the value every
client sent before ML-DSA-65 existed, so the protocol is unchanged for them.

Instructions carrying the selector: `KEYGEN_DILITHIUM_CORE` (0x0C),
`KEYGEN_DILITHIUM` (0x11), `SAMPLE_IN_BALL` (0x0B), `HYBRID_SIGN_HASH` (0x16),
`HYBRID_SIGN_USEROP` (0x17, on *every* APDU of the sequence — the set is fixed
by the `P1 = 0x00` one and a later APDU disagreeing is `SWO_INCORRECT_P1_P2`),
and `SIGN_TX_MLDSA` (0x08, in the low bits of P2 beside the `0x80` more-flag:
`0x80`/`0x00` for ML-DSA-44 as before, `0x81`/`0x01` for ML-DSA-65).

`SIGN_DILITHIUM` (0x0F) does **not** take a selector either (its P2 must be
`0x00`): it signs with the key loaded by the last `KEYGEN_DILITHIUM` /
`KEYGEN_DILITHIUM_CORE`, in that key's parameter set. Load an ML-DSA-65 key
first to get an ML-DSA-65 signature. Its review screen shows the set on a
`Signer` line (`ML-DSA-44` / `ML-DSA-65`), read from the same state the
signature is computed with.

`GET_PK_CHUNK` (0x13) and `GET_SIG_CHUNK` (0x12) do **not** take a selector:
they follow the parameter set of the key currently loaded, and refuse any
`(P1, P2)` slice reaching past its real size with `SWO_WRONG_DATA_LENGTH`
(1312 / 2420 bytes for ML-DSA-44, 1952 / 3309 for ML-DSA-65). The chunk
sequences are therefore:

| | ML-DSA-44 | ML-DSA-65 |
|---|---|---|
| public key | 5x255 + 37 | 7x255 + 167 |
| signature  | 9x255 + 125 | 12x255 + 249 |

**Key separation.** The seed of each set is derived over SLIP-0010 with its own
personalization — `"ML-DSA-44 seed"` (unchanged, so keys stay interoperable
with tooling built against ZKNOX-HW-MLDSA) and `"ML-DSA-65 seed"` — so the two
keys of one BIP32 path are independent: a compromise of one says nothing about
the other, and `rho` differs.

**Device limitation.** `SIGN_TX_MLDSA` answers the public key *and* the
signature in a single APDU (up to 5265 bytes for ML-DSA-65), which needs an
enlarged I/O buffer. On **Nano X** that buffer cannot coexist with the ~14.2 KB
of stack the review-and-signing path needs in 28 KB of SRAM, so the instruction
returns `SWO_INVALID_INS` there. Every ML-DSA feature — both parameter sets —
remains available on Nano X through `HYBRID_SIGN_HASH`, `HYBRID_SIGN_USEROP`
and the `KEYGEN_DILITHIUM` + `SIGN_DILITHIUM` primitives, which return the
ML-DSA material in 255-byte chunks. See `tests/standalone/test_stack_watermark.py`
for the measurement.


### GET PUBLIC ADDRESS

#### Description

This command returns the public key for the given BIP 32 path.

The address can be optionally checked on the device before being returned.

#### Coding

##### `Command`

| CLA | INS   | P1                                                 | P2    | Lc       | Le       |
| --- | ---   | ---                                                | ---   | ---      | ---      |
| E0  |  05   |  00 : return address                               | 00    | variable | variable |
|     |       |  01 : display address and confirm before returning |       |          |          |

##### `Input data`

| Description                                                      | Length |
| ---                                                              | ---    |
| Number of BIP 32 derivations to perform (max 10 levels)          | 1      |
| First derivation index (big endian)                              | 4      |
| ...                                                              | 4      |
| Last derivation index (big endian)                               | 4      |

##### `Output data`

| Description                                                      | Length |
| ---                                                              | ---    |
| Public Key length                                                | 1      |
| Public Key                                                       | var    |
| Chain code length                                                | 1      |
| Chain code                                                       | var    |

### SIGN TRANSACTION

#### Description

This command signs a transaction after having the user validate the transactions parameters.

The input data is the RLP encoded transaction streamed to the device in 255 bytes maximum data chunks.

#### Coding

##### `Command`

| CLA | INS  | P1           | P2           | Lc       | Le       |
| --- | ---  | ---          | ---          | ---      | ---      |
| E0  | 06   | Chunk index  | More chunks  | variable | variable |

**P1 - Chunk index:**

- `0x00`: First chunk (contains BIP32 path)
- `0x01`: Second chunk
- `0x02`: Third chunk
- ...
- `0xFF`: Maximum chunk index

**P2 - More chunks flag:**

- `0x00`: Last chunk (no more data)
- `0x80`: More chunks to follow

##### `Examples`

###### Example 1: Single APDU (small transaction)

When the entire transaction (including BIP32 path) fits in one APDU:

```console
P1:   00  (first chunk)
P2:   00  (last chunk, no more data)
```

###### Example 2: Three APDUs (large transaction)

When transaction data requires chunking across multiple APDUs:

*First APDU (P1=0x00, P2=0x80):*
*Second APDU (P1=0x01, P2=0x80):*
*Third APDU (P1=0x02, P2=0x00):*

##### `Input data (first transaction data block)`

| Description                                               | Length   |
| ---                                                       | ---      |
| Number of BIP 32 derivations to perform (max 10 levels)   | 1        |
| First derivation index (big endian)                       | 4        |
| ...                                                       | 4        |
| Last derivation index (big endian)                        | 4        |

##### `Input data (other transaction data block)`

| Description                                          | Length   |
| ---                                                  | ---      |
| Transaction chunk                                    | variable |

##### `Output data`

| Description                                          | Length   |
| ---                                                  | ---      |
| Signature length                                     | 1        |
| Signature                                            | variable |
| v                                                    | 1        |

### SIGN TOKEN TRANSACTION

#### Description

This command signs a mock token transaction after user on-screen validation.

The application will only display and sign transaction for tokens it has knowledge about (address/ticker/magnitude).
Information is fetched from the internal hardcoded token database, or received from the PROVIDE_TOKEN_INFO API.

The tokens and the token transaction format are made up for showcase purposes.

#### Coding

##### `Command`

| CLA | INS  | P1           | P2           | Lc       | Le       |
| --- | ---  | ---          | ---          | ---      | ---      |
| E0  | 07   | Chunk index  | More chunks  | variable | variable |

**P1 - Chunk index:**

- `0x00`: First chunk (contains BIP32 path)
- `0x01`: Second chunk
- `0x02`: Third chunk
- ...
- `0xFF`: Maximum chunk index

**P2 - More chunks flag:**

- `0x00`: Last chunk (no more data)
- `0x80`: More chunks to follow

##### `Examples`

###### Example 1: Single APDU (small transaction)

When the entire transaction (including BIP32 path) fits in one APDU:

```console
P1:   00  (first chunk)
P2:   00  (last chunk, no more data)
```

###### Example 2: Three APDUs (large transaction)

When transaction data requires chunking across multiple APDUs:

*First APDU (P1=0x00, P2=0x80):*
*Second APDU (P1=0x01, P2=0x80):*
*Third APDU (P1=0x02, P2=0x00):*

##### `Input data (first transaction data block)`

| Description                                               | Length   |
| ---                                                       | ---      |
| Number of BIP 32 derivations to perform (max 10 levels)   | 1        |
| First derivation index (big endian)                       | 4        |
| ...                                                       | 4        |
| Last derivation index (big endian)                        | 4        |

##### `Input data (other transaction data block)`

| Description                                          | Length   |
| ---                                                  | ---      |
| Token transaction chunk (includes 32-byte token address) | variable |

##### `Transaction format`

The token transaction has the following format:

- Nonce (8 bytes, big endian)
- To address (20 bytes)
- Token address (32 bytes) - must be in the token database
- Amount (8 bytes, big endian) - in token's smallest unit
- Memo length (varint)
- Memo (variable length)

##### `Output data`

| Description                                          | Length   |
| ---                                                  | ---      |
| Signature length                                     | 1        |
| Signature                                            | variable |
| v                                                    | 1        |

### GET APP VERSION

#### Description

This command returns the application version

#### Coding

##### `Command`

| CLA | INS | P1  | P2  | Lc   | Le |
| --- | --- | --- | --- | ---  | ---|
| E0  | 03  | 00  | 00  | 00   | 04 |

##### `Input data`

None

##### `Output data`

| Description                       | Length |
| ---                               | ---    |
| Application major version         | 01 |
| Application minor version         | 01 |
| Application patch version         | 01 |

### GET APP NAME

#### Description

This command returns the application name

#### Coding

##### `Command`

| CLA | INS | P1  | P2  | Lc   | Le |
| --- | --- | --- | --- | ---  | ---|
| E0  | 04  | 00  | 00  | 00   | 04 |

##### `Input data`

None

##### `Output data`

| Description           | Length   |
| ---                   | ---      |
| Application name      | variable |

### PROVIDE TOKEN INFO

#### Description

This command provides dynamic token metadata to the device via a CAL (Crypto Asset List) signed descriptor.
The descriptor is a TLV-encoded message signed by the CAL (a Ledger HSM) and the signature
is validated using the device's PKI certificate infrastructure.

Once provided, the dynamic token information takes priority over the hardcoded token database
for subsequent token transaction signing. The token metadata persists in RAM across
commands (including regular transactions) until the app exits or a new token is provided.

This enables tokens to be added without firmware updates.

**IMPORTANT FOR THIRD-PARTY DEVELOPERS:**

- For this feature to work on a given application, the CAL needs to maintain the knowledge
  of the relevant tokens. This feature thus **requires coordination with Ledger teams**
  before implementation. Please reach out before implementing it.
- The hardcoded token database is a simpler token management method as it only involves the application.

Security model

- The CAL key must first be whitelisted with correct permissions on the device PKI,
  this is done by sending a certificate with the OS APDU header (starting by 0xB006)
- We can then send the TLV signed with the CAL key, the os_pki_verify lib call will
  ensure the TLV is signed by a whitelisted authority (the onboarded CAL key).
- In the test framework, we created a local fake CAL key and crafted a certificate
  with TEST permissions. It be accepted by Speculos but not by a real device.

#### Token Lookup Priority

Once a dynamic token is provided via `PROVIDE_TOKEN_INFO`, the token database lookup in `get_token_info()` follows this priority:

1. **Dynamic token (CAL)**: Check a dynamic token has been received
2. **Hardcoded database**: Check built-in token database
3. **Unknown**: Refuses to sign. A fallback method could be implemented instead (Display token address, blind sign, ...)

This means CAL-provided tokens **override** hardcoded database entries with the same address.

#### Persistence Behavior

The dynamic token information is stored in RAM only (not in NVM) and persists across commands:

- Persists across `SIGN_TX` (regular transactions)
- Persists across `SIGN_TOKEN_TX` (token transactions)
- Persists across `GET_PUBLIC_KEY` and other read-only commands
- Cleared when app exits to dashboard
- Overwritten when new `PROVIDE_TOKEN_INFO` command received (only one slot is handled)

#### Coding

##### `Command`

| CLA | INS  | P1  | P2  | Lc       | Le       |
| --- | ---  | --- | --- | ---      | ---      |
| E0  | 22   | 00  | 00  | variable | 00       |

##### `Input data`

The input data is a TLV-encoded descriptor with the following outer tags
(all tags required, order matters for signature verification):

| Tag  | Name           | Length  | Description                                       |
| ---  | ---            | ---     | ---                                               |
| 0x01 | STRUCTURE_TYPE | 1 byte  | Descriptor type (DYNAMIC_TOKEN = 0x90)            |
| 0x02 | VERSION        | 1 byte  | Version of the serialization format               |
| 0x03 | COIN_TYPE      |4 bytes  | SLIP-44 coin type                                 |
| 0x04 | APP_NAME       | var     | Name of the AppCoin. Case sensitive               |
| 0x05 | TICKER         | var     | Token ticker that will be displayed on the device |
| 0x06 | MAGNITUDE      | 1 byte  | Decimals to format the amount in Ticker           |
| 0x07 | TUID           | var     | Token Unique Identifier (app specific)            |
| 0x08 | SIGNATURE      | [70-72] | Signature of above fields                         |

**TUID Field (tag 0x07):**
The TUID field content is application specific. It is recommended to make it a nested TLV structure itself.
In this application, which keeps the example of the Ledger app template, it contains a single tag:

| Tag  | Description        | Length |
| ---  | ---                | ---    |
| 0x10 | Token address      | 32 bytes |

**Signature construction:**
The signature (tag 0x08) is computed over all tags EXCEPT tag 0x08 itself.
In production context, the CAL is responsible for this signature.
In our test framework, we use a mock CAL to dynamically craft signatures.

##### `Output data`

None (returns 0x9000 on success)

##### `Example TLV structure`

```console
01 01 90                    # STRUCTURE_TYPE = DYNAMIC_TOKEN (0x90)
02 01 01                    # VERSION = 1
03 04 80 00 80 01           # CHAIN_ID = 0x80008001 (hardened 0x8001)
04 01 00                    # SIGNER_ALGO = SECP256K1 (0x00)
05 01 08                    # SIGNER_KEY = COIN_META (0x08)
06 40 <64 bytes signature>  # DER_SIGNATURE (r || s)
07 22                       # TUID length (34 bytes including sub-TLV)
   10 20 <32 bytes>         #   Sub-tag 0x10: token address
08 07                       # APP_DATA length (7 bytes)
   04 55534454              #   Ticker length (4) + "USDT"
   06                       #   Decimals (6)
```

##### `Errors`

| SW   | Description                                           |
| ---  | ---                                                   |
| B009 | SW_INVALID_DYNAMIC_TOKEN - TLV parsing failed, signature verification failed, wrong coin type, or TUID validation failed |
| 6A86 | SWO_INCORRECT_P1_P2 - P1 wrong, or P2 not a valid ML-DSA parameter set |
| 6A87 | SWO_WRONG_DATA_LENGTH - Invalid TLV structure length  |

**Note on testing:** Speculos emulator accepts test PKI certificates for signature validation,
but real Ledger devices reject them. This is a OS security feature independent of application code or build flags.

## Status Words

The following standard Status Words are returned for all APDUs.

| SW       | SW name                      | Description                                 |
| ---      | ---                          | ---                                         |
|   6985   | SWO_CONDITIONS_NOT_SATISFIED | Rejected by user                            |
|   6A86   | SWO_INCORRECT_P1_P2          | Either P1 or P2 is incorrect                |
|   6A87   | SWO_WRONG_DATA_LENGTH        | Lc or minimum APDU length is incorrect      |
|   6D00   | SWO_INVALID_INS              | No command exists with INS                  |
|   6E00   | SWO_INVALID_CLA              | Bad CLA used for this application           |
|   6A80   | SWO_INCORRECT_DATA           | Failed to parse raw transaction             |
|   6985   | SWO_CONDITIONS_NOT_SATISFIED | Security issue with bad state               |
|   6600   | SWO_SECURITY_ISSUE           | Signature of raw transaction failed         |
|   B009   | SW_INVALID_DYNAMIC_TOKEN     | Dynamic token TLV parsing/validation failed |
|   9000   | OK                           | Success                                     |
