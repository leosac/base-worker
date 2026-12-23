using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Leosac.CredentialProvisioning.Server.Contracts.Models;

namespace Leosac.CredentialProvisioning.Worker.Provisioning
{
    /// <summary>A bundle refused: bad format, signature missing or wrong, content not matching its hash, not for this worker, older than the one applied.</summary>
    public class WorkerBundleException : Exception
    {
        public WorkerBundleException(string message) : base(message) { }
    }

    /// <summary>A checked bundle: its manifest, and the template contents a downloaded bundle carries (null when pulled).</summary>
    public class WorkerBundleDocument
    {
        public WorkerBundleDocument(WorkerBundle manifest, IReadOnlyDictionary<string, string>? contents)
        {
            Manifest = manifest;
            Contents = contents;
        }

        public WorkerBundle Manifest { get; }

        public IReadOnlyDictionary<string, string>? Contents { get; }
    }

    /// <summary>Reads a bundle envelope (<see cref="WorkerBundleEnvelope"/>) and checks its signature against the public keys pinned in the worker's settings.</summary>
    public static class WorkerBundleReader
    {
        /// <summary>
        /// The bundle of an envelope. With <paramref name="publicKeysPem"/>, the manifest's signature must verify with one of them; without,
        /// an unsigned bundle is accepted (only HTTPS protected it) and a signed one is not checked. Contents are checked when used
        /// (<see cref="CheckContent"/>), against the hashes of the manifest.
        /// </summary>
        public static WorkerBundleDocument Read(string envelopeJson, IReadOnlyCollection<string> publicKeysPem)
        {
            WorkerBundleEnvelope? envelope;
            try
            {
                envelope = JsonSerializer.Deserialize<WorkerBundleEnvelope>(envelopeJson, WorkerBundleEnvelope.JsonOptions);
            }
            catch (JsonException ex)
            {
                throw new WorkerBundleException("The bundle is not valid JSON: " + ex.Message);
            }
            if (envelope == null || envelope.Format != WorkerBundleEnvelope.CurrentFormat || string.IsNullOrEmpty(envelope.Payload))
            {
                throw new WorkerBundleException($"Not a {WorkerBundleEnvelope.CurrentFormat} bundle.");
            }
            byte[] payload;
            try
            {
                payload = Convert.FromBase64String(envelope.Payload);
            }
            catch (FormatException)
            {
                throw new WorkerBundleException("The bundle payload is not Base64.");
            }
            if (publicKeysPem.Count > 0)
            {
                if (envelope.Signature == null)
                {
                    throw new WorkerBundleException("The bundle is not signed, but signing keys are pinned: the server must sign bundles (key management service with a signing key).");
                }
                if (!publicKeysPem.Any(pem => Verify(payload, envelope.Signature, pem)))
                {
                    throw new WorkerBundleException($"The bundle signature (key {envelope.Signature.KeyId}) does not verify with the pinned keys.");
                }
            }
            WorkerBundle? bundle;
            try
            {
                bundle = JsonSerializer.Deserialize<WorkerBundle>(Encoding.UTF8.GetString(payload), WorkerBundleEnvelope.JsonOptions);
            }
            catch (JsonException ex)
            {
                throw new WorkerBundleException("The bundle payload is not valid: " + ex.Message);
            }
            if (bundle == null || bundle.Format != WorkerBundleEnvelope.CurrentFormat)
            {
                throw new WorkerBundleException($"Not a {WorkerBundleEnvelope.CurrentFormat} bundle.");
            }
            return new WorkerBundleDocument(bundle, envelope.Contents);
        }

        /// <summary>Refuses a template content that does not match the hash the signed manifest gives.</summary>
        public static void CheckContent(WorkerBundleTemplate template, string content)
        {
            if (!string.Equals(WorkerBundle.HashContent(content), template.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new WorkerBundleException($"The content of template {template.Id} does not match its hash in the bundle.");
            }
        }

        /// <summary>Whether the signature verifies with that public key (PEM, SubjectPublicKeyInfo); false for another algorithm.</summary>
        public static bool Verify(byte[] payload, WorkerBundleSignature signature, string publicKeyPem)
        {
#if NET
            byte[] value;
            try
            {
                value = Convert.FromBase64String(signature.Value);
            }
            catch (FormatException)
            {
                return false;
            }
            try
            {
                switch (signature.Algorithm)
                {
                    case "ES256":
                        using (var ecdsa = ECDsa.Create())
                        {
                            ecdsa.ImportFromPem(publicKeyPem);
                            return ecdsa.VerifyData(payload, value, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                        }
                    case "RS256":
                        using (var rsa = RSA.Create())
                        {
                            rsa.ImportFromPem(publicKeyPem);
                            return rsa.VerifyData(payload, value, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        }
                    default:
                        return false;
                }
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                // Not a key of this algorithm
                return false;
            }
#else
            throw new PlatformNotSupportedException("Checking bundle signatures needs .NET 8 or later.");
#endif
        }
    }
}
