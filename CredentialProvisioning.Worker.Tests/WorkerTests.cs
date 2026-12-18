using System.Dynamic;
using System.Text.Json;
using Leosac.CredentialProvisioning.Core.Contexts;
using Leosac.CredentialProvisioning.Core.Models;
using Leosac.CredentialProvisioning.Worker;

namespace CredentialProvisioning.Worker.Tests;

[TestClass]
public sealed class WorkerTests
{
    private static WorkerCredentialBase Credential(params (string Name, object Value)[] fields)
    {
        var data = new ExpandoObject();
        var dictionary = (IDictionary<string, object?>)data;
        foreach (var (name, value) in fields)
            dictionary.Add(name, value);
        return new WorkerCredentialBase { Data = data };
    }

    private sealed class TestDeviceContext : DeviceContext;

    public sealed class TestTemplate
    {
        public string Value { get; set; } = "";
    }

    private sealed class TestProcess : CredentialProcess<TestTemplate>
    {
        public override Task Run(DeviceContext deviceCtx) => Task.CompletedTask;
        public Task CompleteCredential(IDictionary<string, object>? changes) => OnCredentialCompleted(changes);
        public Task CompleteProcess(ProvisioningState state) => OnProcessCompleted(state);
        public static Dictionary<string, object>? Changes(WorkerCredentialContext context) => GetFieldChanges(context);
    }

    private sealed class TestWorker : WorkerBase<TestTemplate>
    {
        public IDictionary<string, object>? TokenData { get; private set; }
        public CredentialContext<TestTemplate> ContextFor(string templateId, TestTemplate template, WorkerCredentialBase credential) =>
            CreateCredentialContext(templateId, template, credential);
        protected override CredentialContext<TestTemplate> CreateCredentialContext(string templateId, TestTemplate template, IList<WorkerCredentialBase> credentials) =>
            new() { TemplateId = templateId, TemplateContent = template, Credentials = credentials.ToArray() };
        public CredentialFragmentTemplateParameter[]? LastParameters { get; private set; }
        protected override CredentialContext<TestTemplate> CreateCredentialContext(string templateId, TestTemplate template, IList<WorkerCredentialBase> credentials, CredentialFragmentTemplateParameter[]? parameters)
        {
            LastParameters = parameters;
            return base.CreateCredentialContext(templateId, template, credentials, parameters);
        }
        protected override CredentialProcess<TestTemplate> CreateProcess() => new TestProcess();
        protected override string? GenerateCompletionToken(IDictionary<string, object> data)
        {
            TokenData = data;
            return "completion-token";
        }
    }

    [TestMethod]
    public void Templates_ReplaceByIdAndRespectRevision()
    {
        var worker = new TestWorker();
        worker.LoadTemplate("first", new TestTemplate { Value = "old" }, 2);
        worker.LoadTemplate("second", new TestTemplate { Value = "other" }, 1);
        worker.LoadTemplate("first", new TestTemplate { Value = "new" }, 5);

        Assert.AreEqual("new", worker.GetTemplate("first")!.Value);
        Assert.AreEqual("new", worker.GetTemplate("first", 5)!.Value);
        Assert.AreEqual("new", worker.GetTemplate("first", 4)!.Value);
        Assert.IsNull(worker.GetTemplate("first", 6));
        Assert.IsNull(worker.GetTemplate("missing"));
        CollectionAssert.AreEquivalent(new[] { "first", "second" }, worker.GetTemplates());
    }

    [TestMethod]
    public void JsonTemplates_DeserializeAndIgnoreNull()
    {
        var worker = new TestWorker();
        worker.LoadTemplate("json", "{\"Value\":\"value\"}", 7);
        worker.LoadTemplate("json", "null", 8);
        Assert.AreEqual("value", worker.GetTemplate("json", 7)!.Value);
        Assert.IsNull(worker.GetTemplate("json", 8));
        Assert.ThrowsExactly<JsonException>(() => worker.LoadTemplate("bad", "{"));
        CollectionAssert.AreEquivalent(new[] { "json" }, worker.GetTemplates());
    }

    [TestMethod]
    public void Variants_RequireTemplateAndReplaceOnlyMatchingVariant()
    {
        var worker = new TestWorker();
        Assert.ThrowsExactly<InvalidOperationException>(() => worker.LoadTemplateVariant("missing", "a", null));
        worker.LoadTemplate("id", new TestTemplate { Value = "content" }, 1);
        var original = new[] { new CredentialFragmentTemplateParameter { Name = "original" } };
        var replacement = new[] { new CredentialFragmentTemplateParameter { Name = "replacement" } };
        worker.LoadTemplateVariant("id", "a", original);
        worker.LoadTemplateVariant("id", "b", original);
        worker.LoadTemplateVariant("id", "a", replacement);
        Assert.AreSame(replacement, worker.GetTemplateVariantParameters("id", "a"));
        Assert.AreSame(original, worker.GetTemplateVariantParameters("id", "b"));
        Assert.IsNull(worker.GetTemplateVariantParameters("id", "missing"));
        Assert.IsNull(worker.GetTemplateVariantParameters("missing", "a"));
        worker.LoadTemplate("id", new TestTemplate { Value = "new" }, 2);
        Assert.IsNull(worker.GetTemplateVariantParameters("id", "a"));
    }

    [TestMethod]
    public void InitializeProcess_CreatesContextAndRegistersDistinctProcesses()
    {
        var worker = new TestWorker();
        var first = Credential(("name", "one"));
        var second = Credential(("name", "two"));
        worker.LoadTemplate("id", new TestTemplate { Value = "content" }, 1);
        var process = worker.InitializeProcess("id", first);
        var multiple = worker.InitializeProcess("id", new[] { first, second });
        var direct = worker.ContextFor("direct", new TestTemplate { Value = "template" }, second);
        Assert.AreSame(process, worker.Processes[process.Id]);
        Assert.AreSame(multiple, worker.Processes[multiple.Id]);
        Assert.AreNotEqual(process.Id, multiple.Id);
        Assert.AreEqual("id", process.CredentialContext!.TemplateId);
        Assert.AreEqual("content", process.CredentialContext.TemplateContent!.Value);
        CollectionAssert.AreEqual(new[] { first }, process.CredentialContext.Credentials);
        CollectionAssert.AreEqual(new[] { first, second }, multiple.CredentialContext!.Credentials);
        CollectionAssert.AreEqual(new[] { second }, direct.Credentials);
        Assert.AreEqual("template", direct.TemplateContent!.Value);
    }

    [TestMethod]
    public void QueuedProcess_PassesTheVariantParametersToTheContext()
    {
        var worker = new TestWorker();
        worker.LoadTemplate("id", new TestTemplate { Value = "content" }, 1);
        var parameters = new[] { new CredentialFragmentTemplateParameter { Name = "appAid", Value = "123" } };
        worker.LoadTemplateVariant("id", "variant", parameters);

        var withVariant = worker.Queue.Add("id", Credential(), "variant");
        Assert.IsNotNull(worker.InitializeProcess(withVariant));
        Assert.AreSame(parameters, worker.LastParameters);

        var unknownVariant = worker.Queue.Add("id", Credential(), "other");
        Assert.IsNotNull(worker.InitializeProcess(unknownVariant));
        Assert.IsNull(worker.LastParameters);

        var withoutVariant = worker.Queue.Add("id", Credential());
        Assert.IsNotNull(worker.InitializeProcess(withoutVariant));
        Assert.IsNull(worker.LastParameters);

        worker.InitializeProcess("id", new[] { Credential() }, "variant");
        Assert.AreSame(parameters, worker.LastParameters);
    }

    [TestMethod]
    public async Task QueuedProcess_PropagatesExistingFieldsAndCompletes()
    {
        var worker = new TestWorker();
        var credential = Credential(("existing", "old"), ("unchanged", 123));
        worker.LoadTemplate("id", new TestTemplate { Value = "content" }, 1);
        var id = worker.Queue.Add("id", credential, "variant");
        var item = worker.Queue.Get(id)!;
        var process = (TestProcess)worker.InitializeProcess(id)!;

        await process.CompleteCredential(null);
        await process.CompleteCredential(new Dictionary<string, object> { ["existing"] = "updated", ["unknown"] = "ignored" });
        var data = (IDictionary<string, object?>)credential.Data;
        Assert.AreEqual("updated", data["existing"]);
        Assert.AreEqual(123, data["unchanged"]);
        Assert.IsFalse(data.ContainsKey("unknown"));
        await process.CompleteProcess(ProvisioningState.Completed);
        Assert.AreEqual("completion-token", item.CompletionToken);
        Assert.AreSame<object>(data, worker.TokenData);
        Assert.IsTrue(item.Removing);
        Assert.AreSame(item, worker.Queue.Get(id));
        worker.Queue.Remove(id);
    }

    [TestMethod]
    public async Task QueuedProcess_FailureSchedulesRemovalWithoutToken()
    {
        var worker = new TestWorker();
        var id = worker.Queue.Add("missing-template", Credential());
        var item = worker.Queue.Get(id)!;
        var process = (TestProcess)worker.InitializeProcess(id)!;
        Assert.IsNull(process.CredentialContext!.TemplateContent);
        await process.CompleteProcess(ProvisioningState.Failed);
        Assert.IsTrue(item.Removing);
        Assert.IsNull(item.CompletionToken);
        Assert.IsNull(worker.TokenData);
        worker.Queue.Remove(id);
        Assert.IsNull(worker.InitializeProcess(id));
    }

    [TestMethod]
    public void Queue_AddGetAndRemovePreserveItemInformation()
    {
        var queue = new WorkerQueue();
        var credential = Credential();
        var first = queue.Add("template", credential, "variant");
        var second = queue.Add("template", credential);
        Assert.AreNotEqual(first, second);
        var item = queue.Get(first)!;
        Assert.AreEqual("template", item.TemplateId);
        Assert.AreEqual("variant", item.VariantCode);
        Assert.AreSame(credential, item.Credential);
        Assert.IsNull(queue.Get(second)!.VariantCode);
        Assert.IsFalse(item.Removing);
        queue.ScheduleRemove("absent");
        queue.Remove("absent");
        queue.Remove(first);
        Assert.IsNull(queue.Get(first));
        Assert.IsNotNull(queue.Get(second));
    }

    [TestMethod]
    public void Fields_UpdateOnlyExistingNonNullChangedValuesAndTrackOnce()
    {
        var credential = Credential(("name", "old"), ("hex", "00"), ("number", 42));
        var context = new WorkerCredentialContext(new TestDeviceContext(), credential);
        context.UpdateFieldValue("missing", "ignored");
        context.UpdateFieldValue("name", null);
        context.UpdateFieldValue("number", "42");
        Assert.AreEqual(0, context.FieldsChanged.Count);
        context.UpdateFieldValue("name", "new");
        context.UpdateFieldValue("name", "newer");
        context.UpdateFieldValue("hex", new byte[] { 0xab, 0xcd });
        Assert.AreEqual("newer", context.GetFieldValue("name"));
        Assert.AreEqual("ABCD", context.GetFieldValue("hex"));
        Assert.AreEqual(42, context.GetFieldValue("number"));
        Assert.IsNull(context.GetFieldValue("missing"));
        CollectionAssert.AreEqual(new[] { "name", "hex" }, context.FieldsChanged.ToArray());
        var changes = TestProcess.Changes(context)!;
        Assert.AreEqual(2, changes.Count);
        Assert.AreEqual("newer", changes["name"]);
        Assert.AreEqual("ABCD", changes["hex"]);
    }

    [TestMethod]
    public void Fields_WithoutCredentialAndMissingChangedKeysAreHandled()
    {
        var empty = new WorkerCredentialContext(new TestDeviceContext());
        empty.UpdateFieldValue("missing", "value");
        Assert.IsNull(empty.GetFieldValue("missing"));
        Assert.IsNull(TestProcess.Changes(empty));
        var context = new WorkerCredentialContext(new TestDeviceContext(), Credential(("known", "value")));
        context.FieldsChanged.Add("missing");
        Assert.AreEqual(0, TestProcess.Changes(context)!.Count);
    }

    [TestMethod]
    public void BinaryFields_ConvertSupportedTypesAndRejectInvalidHex()
    {
        var bytes = new byte[] { 1, 2, 255 };
        var context = new WorkerCredentialContext(new TestDeviceContext(), Credential(
            ("bytes", bytes), ("hex", "aabb"), ("signed", -123L), ("unsigned", 123UL), ("invalid", "xyz")));
        Assert.AreSame(bytes, context.GetBinaryFieldValue("bytes"));
        CollectionAssert.AreEqual(new byte[] { 0xaa, 0xbb }, context.GetBinaryFieldValue("hex"));
        CollectionAssert.AreEqual(BitConverter.GetBytes(-123L), context.GetBinaryFieldValue("signed"));
        CollectionAssert.AreEqual(BitConverter.GetBytes(123UL), context.GetBinaryFieldValue("unsigned"));
        Assert.IsNull(context.GetBinaryFieldValue("missing"));
        Assert.ThrowsExactly<FormatException>(() => context.GetBinaryFieldValue("invalid"));
    }

    [TestMethod]
    public async Task ProcessEvents_AwaitHandlersAndAllowNoSubscribers()
    {
        var process = new TestProcess();
        await process.CompleteCredential(null);
        await process.CompleteProcess(ProvisioningState.Default);
        object? credentialSender = null;
        IDictionary<string, object>? received = null;
        ProvisioningState state = ProvisioningState.Default;
        process.CredentialCompleted += (sender, changes) => { credentialSender = sender; received = changes; return Task.CompletedTask; };
        process.ProcessCompleted += (sender, value) => { state = value; return Task.CompletedTask; };
        var payload = new Dictionary<string, object> { ["field"] = "value" };
        await process.CompleteCredential(payload);
        await process.CompleteProcess(ProvisioningState.Completed);
        Assert.AreSame(process, credentialSender);
        Assert.AreSame(payload, received);
        Assert.AreEqual(ProvisioningState.Completed, state);
    }
}
