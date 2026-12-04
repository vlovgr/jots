# Overview

Jots is a library for working with [JSON Web Tokens (JWTs)](https://en.wikipedia.org/wiki/JSON_Web_Token) in [Scala](https://www.scala-lang.org), [Scala.js](https://www.scala-js.org) and [Scala Native](https://scala-native.org).

- Features cross-platform [cryptography](features/cryptography.md) for Scala, Scala.js (Node.js) and Scala Native (OpenSSL).
- Supports [signing](features/signing.md) and [verification](features/verification.md) for standard ECDSA, EdDSA, HMAC and RSA algorithms.
- Provides [testing](features/testing.md) support with [ScalaCheck](https://scalacheck.org) generators and String interpolators for secrets.
- Separates [token parsing and verification](features/verification.md#separate-parsing-verification-and-decoding), so tokens can be inspected before verification.
- Handles token signing with a [JSON Web Key (JWK)](features/signing.md#json-web-key) and verification with a [JWK Set](features/verification.md#json-web-key-set).
- Integrates with [http4s](https://http4s.org) for [authentication](integrations/http4s.md#auth-middleware) and for JWK Set [refreshing verification](integrations/http4s.md#refreshing-verification).
- Based on the [cats-effect](https://typelevel.org/cats-effect), [circe-jawn](https://circe.io/circe), [literally](https://github.com/typelevel/literally) and [scodec-bits](https://github.com/scodec/scodec-bits) libraries.

Documentation is kept up-to-date, currently documenting v@VERSION@ on Scala @SCALA_DOCS_VERSION@.

## Getting Started

To get started with [sbt](https://scala-sbt.org), add the following line to your `build.sbt` file.

```scala
libraryDependencies += "@ORGANIZATION@" %% "jots" % "@VERSION@"
```

Published for Scala @SCALA_PUBLISH_VERSIONS@, Scala.js @SCALA_JS_MAJOR_MINOR_VERSION@ and Scala Native @SCALA_NATIVE_MAJOR_MINOR_VERSION@.

For changes between versions, please refer to the [release notes](https://github.com/vlovgr/jots/releases).

For Scala.js or Scala Native, replace the `%%` with `%%%` above.

Signing and verification is covered in the [introduction](introduction.md).

### Runtime Versions

The library relies on each platform's native cryptography ([Java](https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html), [Node.js](https://nodejs.org/api/crypto.html) and [OpenSSL](https://docs.openssl.org/3.0/man7/crypto/)). The minimum required runtime version depends on the platform and algorithms being used. Prefer the latest runtime version available, as it usually has the best security posture. Following is some general guidance on minimum recommended versions.

- For Scala on the JVM, use Java 21 (LTS) or a later version.
- For Scala.js on Node.js, use Node.js 22 (LTS) or a later version.
- For Scala Native using OpenSSL, use OpenSSL 3.x or a later version.

### Supported Algorithms

Refer to the table below for a list of supported signing algorithms.

| Algorithm | Algorithm Description                          |
| --------- | ---------------------------------------------- |
| `Ed25519` | EdDSA using the Ed25519 curve                  |
| `Ed448`   | EdDSA using the Ed448 curve                    |
| `ES256`   | ECDSA using P-256 and SHA-256                  |
| `ES384`   | ECDSA using P-384 and SHA-384                  |
| `ES512`   | ECDSA using P-521 and SHA-512                  |
| `HS256`   | HMAC using SHA-256                             |
| `HS384`   | HMAC using SHA-384                             |
| `HS512`   | HMAC using SHA-512                             |
| `PS256`   | RSASSA-PSS using SHA-256 and MGF1 with SHA-256 |
| `PS384`   | RSASSA-PSS using SHA-384 and MGF1 with SHA-384 |
| `PS512`   | RSASSA-PSS using SHA-512 and MGF1 with SHA-512 |
| `RS256`   | RSASSA-PKCS1-v1_5 using SHA-256                |
| `RS384`   | RSASSA-PKCS1-v1_5 using SHA-384                |
| `RS512`   | RSASSA-PKCS1-v1_5 using SHA-512                |

## Dependencies

Refer to the table below for dependencies and version support across modules.

| Module         | Dependencies                                                                                               | Scala                          |
| -------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `jots`         | `jots-crypto` and circe-jawn @CIRCE_VERSION@                                                               | Scala @SCALA_PUBLISH_VERSIONS@ |
| `jots-crypto`  | cats-effect-kernel @CATS_EFFECT_VERSION@, literally @LITERALLY_VERSION@, scodec-bits @SCODEC_BITS_VERSION@ | Scala @SCALA_PUBLISH_VERSIONS@ |
| `jots-http4s`  | `jots` and http4s @HTTP4S_VERSION@                                                                         | Scala @SCALA_PUBLISH_VERSIONS@ |
| `jots-testing` | `jots` and cats-effect @CATS_EFFECT_VERSION@, scalacheck @SCALACHECK_VERSION@                              | Scala @SCALA_PUBLISH_VERSIONS@ |

For Scala.js and Scala Native version support, refer to the following table.

| Module         | Scala.js                                                                 | Scala Native                                                                     |
| -------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| `jots`         | Scala.js @SCALA_JS_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) | Scala Native @SCALA_NATIVE_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) |
| `jots-crypto`  | Scala.js @SCALA_JS_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) | Scala Native @SCALA_NATIVE_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) |
| `jots-http4s`  | Scala.js @SCALA_JS_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) | Scala Native @SCALA_NATIVE_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) |
| `jots-testing` | Scala.js @SCALA_JS_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) | Scala Native @SCALA_NATIVE_MAJOR_MINOR_VERSION@ (Scala @SCALA_PUBLISH_VERSIONS@) |

## Specifications

Refer to the table below for specifications relevant to the library.

| Specification                                           | Description                                               |
| ------------------------------------------------------- | --------------------------------------------------------- |
| [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html) | Internet X.509 PKI Certificate and CRL Profile            |
| [RFC 5915](https://www.rfc-editor.org/rfc/rfc5915.html) | Elliptic Curve Private Key Structure (SEC 1)              |
| [RFC 5958](https://www.rfc-editor.org/rfc/rfc5958.html) | Asymmetric Key Packages (PKCS #8)                         |
| [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html) | OAuth 2.0 Bearer Token Usage                              |
| [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468.html) | Textual Encodings of PKIX, PKCS, and CMS Structures (PEM) |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html) | JSON Web Signature (JWS)                                  |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html) | JSON Web Key (JWK)                                        |
| [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html) | JSON Web Algorithms (JWA)                                 |
| [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html) | JSON Web Token (JWT)                                      |
| [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) | RSA Cryptography Specifications (PKCS #1)                 |
| [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html) | CFRG ECDH and Signatures in JOSE                          |
| [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) | JSON Web Token Best Current Practices                     |
| [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) | Fully-Specified Algorithms for JOSE and COSE              |

The following IANA registries list the registered names used by the library.

- [JSON Object Signing and Encryption (JOSE)](https://www.iana.org/assignments/jose) for algorithms, header parameters and keys.
- [JSON Web Token (JWT)](https://www.iana.org/assignments/jwt) for the standard registered claims normally used in JWTs.
- [Media Types](https://www.iana.org/assignments/media-types) for the media types for JWT, JSON Web Key (JWK) and JWK Set.
- [HTTP Authentication Schemes](https://www.iana.org/assignments/http-authschemes) for the `Bearer` authentication scheme.

## Compatibility

Backwards binary compatibility for the library is guaranteed between patch versions.

Release version `@MAJOR_VERSION@.a.b` is backwards binary compatible with `@MAJOR_VERSION@.a.c` for any `b > c`.

The compatibility guarantee is according to the [Early SemVer](https://www.scala-lang.org/blog/2021/02/16/preventing-version-conflicts-with-versionscheme.html#early-semver-and-sbt-version-policy) version scheme.

## Signatures

Stable release artifacts are signed with the [`9819 86BC 3219 D379`](https://keys.openpgp.org/search?q=0DF88F31EB3724D8A7183458981986BC3219D379) key.

## Snapshots

To use the latest snapshot release, add the following lines to your `build.sbt` file.

```scala
resolvers += Resolver.sonatypeCentralSnapshots

libraryDependencies += "@ORGANIZATION@" %% "jots" % "@SNAPSHOT_VERSION@"
```

## Participation

Everyone is expected to follow the [Typelevel Code of Conduct](https://typelevel.org/code-of-conduct/) as described [here](https://github.com/vlovgr/jots/blob/main/.github/CODE_OF_CONDUCT.md).

## License

The library is distributed under the [Apache License, Version 2.0](https://github.com/vlovgr/jots/blob/main/license.txt).
