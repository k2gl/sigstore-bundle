# Choosing the contents of a Sigstore bundle

Choose the content according to what was signed:

- For an authenticated in-toto statement, use `BundleBuilder::forDsse()` with
  the signed DSSE envelope.
- For a direct artifact signature, use `BundleBuilder::forMessageSignature()` with
  its algorithm, raw digest and signature. Use the original artifact bytes when
  checking the signature.

Add verification material corresponding to the signing identity. Keyless
signatures need the signing certificate. For key-based signatures, the public-key
hint identifies the key in the verifier's trusted configuration.

Preserve the original transparency log entry and its proof. Add a trusted RFC
3161 timestamp when the log and verification policy require independent evidence
of signing time, including keyless verification using Rekor v2.

Store the serialized bundle beside the artifact as `<artifact>.sigstore.json`.
Before distribution, verify the bundle with the artifact, trust roots and identity
policy using [k2gl/sigstore-verify](https://github.com/k2gl/sigstore-verify) or a
compatible reference verifier. The [README](../README.md#usage) shows the inputs
required by each builder.
