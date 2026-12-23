using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Leosac.CredentialProvisioning.Core.Contexts;
using Leosac.CredentialProvisioning.Core.Models;
using Leosac.CredentialProvisioning.Server.Contracts.Models;
using Leosac.CredentialProvisioning.Worker;
using Leosac.CredentialProvisioning.Worker.Provisioning;

namespace CredentialProvisioning.Worker.Tests;

/// <summary>
/// Provisioning bundles: manifest signature checked against pinned keys, contents checked against their hash and fetched only when
/// new, templates and keys applied as a whole without touching those loaded another way, never an older bundle, sync requests while busy.
/// </summary>
[TestClass]
public sealed class ProvisioningTests
{
    public sealed class Tpl
    {
        public string Value { get; set; } = "";
    }

    private sealed class Process : CredentialProcess<Tpl>
    {
        public override Task Run(DeviceContext deviceCtx) => Task.CompletedTask;
        public Task Complete() => OnProcessCompleted(ProvisioningState.Completed);
    }

    private sealed class Worker : WorkerBase<Tpl>
    {
        protected override CredentialContext<Tpl> CreateCredentialContext(string templateId, Tpl template, IList<WorkerCredentialBase> credentials) =>
            new() { TemplateId = templateId, TemplateContent = template, Credentials = credentials.ToArray() };
        protected override CredentialProcess<Tpl> CreateProcess() => new Process();
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(answer(request));
        }
    }

    private static readonly Guid TemplateA = Guid.NewGuid();
    private static readonly Guid TemplateB = Guid.NewGuid();
    private static readonly Guid KeyA = Guid.NewGuid();
    private static readonly Guid KeyB = Guid.NewGuid();

    private static string Content(string value) => "{\"value\":\"" + value + "\"}";

    /// <summary>A manifest and the contents it names.</summary>
    private static (WorkerBundle Manifest, Dictionary<string, string> Contents) Bundle(string revision, DateTime generated, params (Guid Id, string Value, Guid[] Keys)[] templates)
    {
        var contents = templates.Select(t => Content(t.Value)).Distinct().ToDictionary(WorkerBundle.HashContent);
        var manifest = new WorkerBundle
        {
            Revision = revision,
            FragmentType = "RFID",
            GeneratedUtc = generated,
            IncludesKeyValues = true,
            Templates = templates.Select(t => new WorkerBundleTemplate
            {
                Id = t.Id,
                Revision = 1700000000,
                Sha256 = WorkerBundle.HashContent(Content(t.Value)),
                Variants = [new WorkerBundleTemplateVariant { Code = "v1", Parameters = [new CredentialFragmentTemplateParameter { Name = "p", Value = t.Value }] }],
            }).ToList(),
            Keys = templates.SelectMany(t => t.Keys).Distinct().Select(id => new CredentialKey { Id = id, KeyType = "AES128", KeyStoreType = "database", Value = "00" }).ToList(),
        };
        return (manifest, contents);
    }

    private static string Seal(WorkerBundle manifest, ECDsa? signer = null, Dictionary<string, string>? contents = null)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(manifest, WorkerBundleEnvelope.JsonOptions);
        var envelope = new WorkerBundleEnvelope { Payload = Convert.ToBase64String(payload), Contents = contents };
        if (signer != null)
        {
            envelope.Signature = new WorkerBundleSignature { KeyId = "k1", Algorithm = "ES256", Value = Convert.ToBase64String(signer.SignData(payload, HashAlgorithmName.SHA256)) };
        }
        return JsonSerializer.Serialize(envelope, WorkerBundleEnvelope.JsonOptions);
    }

    private static Tpl? Parse(string json) => JsonSerializer.Deserialize<Tpl>(json, WorkerBundleEnvelope.JsonOptions);

    [TestMethod]
    public void Reader_ChecksTheSignatureAgainstThePinnedKeys()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinned = new[] { signer.ExportSubjectPublicKeyInfoPem() };
        var (bundle, _) = Bundle("r1", DateTime.UtcNow, (TemplateA, "a", [KeyA]));

        Assert.AreEqual("r1", WorkerBundleReader.Read(Seal(bundle, signer), pinned).Manifest.Revision);
        Assert.AreEqual(KeyA, WorkerBundleReader.Read(Seal(bundle, signer), [other.ExportSubjectPublicKeyInfoPem(), pinned[0]]).Manifest.Keys.Single().Id, "Any pinned key may sign");
        Assert.ThrowsExactly<WorkerBundleException>(() => WorkerBundleReader.Read(Seal(bundle, other), pinned));
        Assert.ThrowsExactly<WorkerBundleException>(() => WorkerBundleReader.Read(Seal(bundle), pinned), "Unsigned while keys are pinned");
        Assert.AreEqual("r1", WorkerBundleReader.Read(Seal(bundle), []).Manifest.Revision, "Nothing pinned: unsigned accepted");

        // A manifest changed after signing
        var envelope = JsonSerializer.Deserialize<WorkerBundleEnvelope>(Seal(bundle, signer), WorkerBundleEnvelope.JsonOptions)!;
        envelope.Payload = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(Bundle("r1", DateTime.UtcNow, (TemplateA, "evil", [KeyA])).Manifest, WorkerBundleEnvelope.JsonOptions));
        Assert.ThrowsExactly<WorkerBundleException>(() => WorkerBundleReader.Read(JsonSerializer.Serialize(envelope, WorkerBundleEnvelope.JsonOptions), pinned));
        Assert.ThrowsExactly<WorkerBundleException>(() => WorkerBundleReader.Read("{\"format\":\"cps-worker-bundle/1\",\"payload\":\"e30=\"}", []));
    }

    [TestMethod]
    public void Apply_ReplacesWhatTheFormerBundleLoaded_AndLeavesTheRestAlone()
    {
        var worker = new Worker();
        worker.LoadTemplate("local", new Tpl { Value = "mine" });
        var keys = new Dictionary<Guid, CredentialKey>();
        var provisioner = new WorkerProvisioner<Tpl>(worker, new WorkerProvisioningOptions { BundleFile = "x", FragmentType = "RFID" }, Parse,
            (added, removed) =>
            {
                foreach (var id in removed) keys.Remove(id);
                foreach (var key in added) keys[key.Id] = key;
            });
        var t0 = DateTime.UtcNow;

        var (first, firstContents) = Bundle("r1", t0, (TemplateA, "a", [KeyA]), (TemplateB, "b", [KeyB]));
        Assert.IsTrue(provisioner.Apply(first, firstContents));
        Assert.AreEqual("a", worker.GetTemplate(TemplateA.ToString(), 1700000000)!.Value);
        Assert.AreEqual("a", worker.GetTemplateVariantParameters(TemplateA.ToString(), "v1")!.Single().Value);
        CollectionAssert.AreEquivalent(new[] { KeyA, KeyB }, keys.Keys);
        Assert.IsFalse(provisioner.Apply(first, firstContents), "Same revision: nothing to do");

        var (second, secondContents) = Bundle("r2", t0.AddMinutes(1), (TemplateA, "a2", [KeyA]));
        Assert.IsTrue(provisioner.Apply(second, secondContents));
        Assert.AreEqual("a2", worker.GetTemplate(TemplateA.ToString())!.Value);
        Assert.IsNull(worker.GetTemplate(TemplateB.ToString()), "Gone from the bundle");
        CollectionAssert.AreEquivalent(new[] { KeyA }, keys.Keys);
        Assert.AreEqual("mine", worker.GetTemplate("local")!.Value, "Not loaded by a bundle");

        var (older, olderContents) = Bundle("r0", t0, (TemplateB, "old", []));
        Assert.ThrowsExactly<WorkerBundleException>(() => provisioner.Apply(older, olderContents), "Never back to an older bundle");
        var (print, printContents) = Bundle("r3", t0.AddMinutes(2));
        print.FragmentType = "Print";
        Assert.ThrowsExactly<WorkerBundleException>(() => provisioner.Apply(print, printContents));
        var (forged, forgedContents) = Bundle("r4", t0.AddMinutes(3), (TemplateA, "a4", []));
        forgedContents[forged.Templates[0].Sha256] = Content("not what the manifest says");
        Assert.ThrowsExactly<WorkerBundleException>(() => provisioner.Apply(forged, forgedContents), "Content not matching its hash");
        Assert.AreEqual("r2", provisioner.Status.Revision);
    }

    [TestMethod]
    public async Task Sync_FetchesOnlyTheContentsItDoesNotHave()
    {
        var t0 = DateTime.UtcNow;
        var current = Bundle("r1", t0, (TemplateA, "a", []), (TemplateB, "b", []));
        var status = HttpStatusCode.OK;
        var handler = new Handler(request =>
        {
            if (status != HttpStatusCode.OK)
            {
                return new HttpResponseMessage(status);
            }
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/Bundle", StringComparison.Ordinal))
            {
                return request.Headers.IfNoneMatch.Any(e => e.Tag == "\"" + current.Manifest.Revision + "\"")
                    ? new HttpResponseMessage(HttpStatusCode.NotModified)
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Seal(current.Manifest), Encoding.UTF8, "application/json") };
            }
            var sha = path.Split('/').Last();
            return current.Contents.TryGetValue(sha, out var content)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(content, Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var worker = new Worker();
        var provisioner = new WorkerProvisioner<Tpl>(worker, new WorkerProvisioningOptions { Server = "https://cps.example/", Token = "cpswt_secret" }, Parse,
            http: new HttpClient(handler));

        Assert.IsTrue(await provisioner.SyncAsync());
        Assert.AreEqual("https://cps.example/api/WorkerProvisioning/Bundle", handler.Requests[0].RequestUri!.ToString());
        Assert.IsTrue(handler.Requests.All(r => r.Headers.GetValues(WorkerProvisioner<Tpl>.TokenHeader).Single() == "cpswt_secret"));
        Assert.AreEqual(3, handler.Requests.Count, "The manifest, then both contents");
        Assert.AreEqual("b", worker.GetTemplate(TemplateB.ToString())!.Value);

        Assert.IsFalse(await provisioner.SyncAsync());
        Assert.AreEqual(4, handler.Requests.Count, "Unchanged: 304, nothing else");

        // B changed: only its content is fetched
        current = Bundle("r2", t0.AddMinutes(1), (TemplateA, "a", []), (TemplateB, "b2", []));
        handler.Requests.Clear();
        Assert.IsTrue(await provisioner.SyncAsync());
        Assert.AreEqual(2, handler.Requests.Count);
        StringAssert.EndsWith(handler.Requests[1].RequestUri!.AbsolutePath, "/" + TemplateB.ToString("D") + "/" + current.Manifest.Templates[1].Sha256);
        Assert.AreEqual("b2", worker.GetTemplate(TemplateB.ToString())!.Value);

        status = HttpStatusCode.Unauthorized;
        await Assert.ThrowsExactlyAsync<WorkerBundleException>(() => provisioner.SyncAsync());
        StringAssert.Contains(provisioner.Status.LastError, "token");
        Assert.AreEqual("b2", worker.GetTemplate(TemplateB.ToString())!.Value, "The former bundle stays applied");
    }

    [TestMethod]
    public async Task Sync_ReadsTheManifestAgain_WhenATemplateChangedMeanwhile()
    {
        var t0 = DateTime.UtcNow;
        var stale = Bundle("r1", t0, (TemplateA, "old", []));
        var fresh = Bundle("r2", t0.AddSeconds(1), (TemplateA, "new", []));
        var manifests = 0;
        var handler = new Handler(request =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/Bundle", StringComparison.Ordinal))
            {
                // The first manifest names a content the server no longer has
                var manifest = manifests++ == 0 ? stale.Manifest : fresh.Manifest;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Seal(manifest), Encoding.UTF8, "application/json") };
            }
            var sha = request.RequestUri.AbsolutePath.Split('/').Last();
            return fresh.Contents.TryGetValue(sha, out var content)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(content) }
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var worker = new Worker();
        var provisioner = new WorkerProvisioner<Tpl>(worker, new WorkerProvisioningOptions { Server = "https://cps.example", Token = "t" }, Parse, http: new HttpClient(handler));

        Assert.IsTrue(await provisioner.SyncAsync());
        Assert.AreEqual(2, manifests);
        Assert.AreEqual("new", worker.GetTemplate(TemplateA.ToString())!.Value);
        Assert.AreEqual("r2", provisioner.Status.Revision);
    }

    [TestMethod]
    public async Task WhenIdle_SyncRequestsWhileBusyAskToComeBack_AndApplyOnceIdle()
    {
        var file = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
        var (bundle, contents) = Bundle("r1", DateTime.UtcNow, (TemplateA, "a", []));
        File.WriteAllText(file, Seal(bundle, contents: contents));
        try
        {
            var worker = new Worker();
            worker.LoadTemplate("t", new Tpl());
            var process = (Process)worker.InitializeProcess("t", new WorkerCredentialBase());
            var provisioner = new WorkerProvisioner<Tpl>(worker, new WorkerProvisioningOptions
            {
                BundleFile = file, ApplyMode = WorkerProvisioningApplyMode.WhenIdle, IntervalSeconds = 0, BusyRetryAfterSeconds = 30,
            }, Parse);

            Assert.AreEqual(1, worker.ActiveProcessCount);
            var answer = provisioner.RequestSync();
            Assert.IsTrue(answer.Busy);
            Assert.AreEqual(30, answer.RetryAfterSeconds);

            using var stop = new CancellationTokenSource();
            var run = provisioner.RunAsync(stop.Token);
            await Task.Delay(300);
            Assert.IsNull(worker.GetTemplate(TemplateA.ToString()), "Waits while a process runs");

            await process.Complete();
            Assert.AreEqual(0, worker.ActiveProcessCount);
            for (var i = 0; i < 50 && worker.GetTemplate(TemplateA.ToString()) == null; i++)
            {
                await Task.Delay(100);
            }
            Assert.AreEqual("a", worker.GetTemplate(TemplateA.ToString())!.Value, "From the contents of the downloaded file");
            Assert.IsFalse(provisioner.RequestSync().Busy);
            stop.Cancel();
            await run;
        }
        finally
        {
            File.Delete(file);
        }
    }
}
