using System.Net;
using System.Net.Http;
using Leosac.CredentialProvisioning.Core.Models;
using Leosac.CredentialProvisioning.Server.Contracts.Models;

namespace Leosac.CredentialProvisioning.Worker.Provisioning
{
    /// <summary>When a new bundle is applied.</summary>
    public enum WorkerProvisioningApplyMode
    {
        /// <summary>
        /// As soon as it is read. A process already started keeps the template it started with, so the change lands between items;
        /// keys the new bundle no longer holds are removed at once.
        /// </summary>
        Immediate,

        /// <summary>Only when no process runs (waits at most <see cref="WorkerProvisioningOptions.MaxIdleWaitSeconds"/>), e.g. during a production run.</summary>
        WhenIdle,
    }

    public class WorkerProvisioningOptions
    {
        /// <summary>Address of the Credential Provisioning Server the bundle is pulled from; empty to read <see cref="BundleFile"/> only.</summary>
        public string? Server { get; set; }

        /// <summary>The worker's provisioning token (team page, Workers tab). Give it through a secret, never in a shared file.</summary>
        public string? Token { get; set; }

        /// <summary>A bundle downloaded from the team page, read when there is no <see cref="Server"/> (offline worker).</summary>
        public string? BundleFile { get; set; }

        /// <summary>Public keys (PEM, or paths of PEM files) of <c>GET api/WorkerProvisioning/SigningKeys</c>: bundles must be signed by one.</summary>
        public string[]? PublicKeys { get; set; }

        /// <summary>The fragment type the worker serves (e.g. RFID): a bundle of another type is refused. Empty: not checked.</summary>
        public string? FragmentType { get; set; }

        /// <summary>Seconds between two checks of the server (an unchanged bundle costs a 304). 0: only at start and on request.</summary>
        public int IntervalSeconds { get; set; } = 300;

        public WorkerProvisioningApplyMode ApplyMode { get; set; } = WorkerProvisioningApplyMode.Immediate;

        /// <summary>With <see cref="WorkerProvisioningApplyMode.WhenIdle"/>, the longest wait for idleness before applying anyway.</summary>
        public int MaxIdleWaitSeconds { get; set; } = 600;

        /// <summary>Seconds a sync request is asked to come back after, when the worker is busy and waits for idleness.</summary>
        public int BusyRetryAfterSeconds { get; set; } = 60;

        public bool IsEnabled => !string.IsNullOrEmpty(Server) || !string.IsNullOrEmpty(BundleFile);
    }

    /// <summary>What the worker reports about its provisioning.</summary>
    public class WorkerProvisioningStatus
    {
        public string? Revision { get; set; }

        public DateTime? GeneratedUtc { get; set; }

        public DateTime? LastSyncUtc { get; set; }

        public DateTime? LastAppliedUtc { get; set; }

        public string? LastError { get; set; }

        public bool SyncPending { get; set; }

        public int Templates { get; set; }

        public int Keys { get; set; }
    }

    /// <summary>Answer to a sync request: accepted, or busy (come back after <see cref="RetryAfterSeconds"/>; the sync is kept anyway).</summary>
    public class WorkerSyncRequestResult
    {
        public bool Busy { get; set; }

        public int RetryAfterSeconds { get; set; }
    }

    /// <summary>
    /// Keeps a worker's templates (and, through <c>applyKeys</c>, its keys) in step with its bundle: the signed manifest pulled from the
    /// server with the provisioning token (ETag, unchanged = 304) or read from a downloaded file; only the template contents the worker
    /// does not have yet are fetched (by their hash, checked against the manifest); checked (signature, format, fragment type, never older
    /// than the one applied); applied as a whole once everything is there. Templates and keys loaded another way (repository folder,
    /// management API) are left alone.
    /// </summary>
    public class WorkerProvisioner<T>
    {
        public const string BundlePath = "api/WorkerProvisioning/Bundle";
        public const string TemplatePath = "api/WorkerProvisioning/Template/";
        public const string TokenHeader = "X-Worker-Token";

        private readonly WorkerBase<T> _worker;
        private readonly WorkerProvisioningOptions _options;
        private readonly Func<string, T?> _parseTemplate;
        private readonly Action<IReadOnlyList<CredentialKey>, IReadOnlyCollection<Guid>>? _applyKeys;
        private readonly HttpClient? _http;
        private readonly Action<string>? _log;
        private readonly IReadOnlyCollection<string> _publicKeys;
        private readonly SemaphoreSlim _signal = new(0);
        private readonly SemaphoreSlim _sync = new(1, 1);
        private readonly object _state = new();
        private HashSet<string> _templateIds = new();
        // Parsed contents of the applied templates by SHA-256: an unchanged template is never fetched again
        private Dictionary<string, T> _contents = new(StringComparer.OrdinalIgnoreCase);
        private HashSet<Guid> _keyIds = new();
        private WorkerProvisioningStatus _status = new();
        private int _pending;

        /// <param name="parseTemplate">Template content (JSON) to the worker's template type, as the worker reads its repository files.</param>
        /// <param name="applyKeys">The bundle's keys, and the ids of keys of the former bundle to remove; null for a worker without keys.</param>
        /// <param name="http">Client for <see cref="WorkerProvisioningOptions.Server"/>; the provisioner adds the token header itself.</param>
        /// <param name="log">Messages (errors and changes), never a key value or the token.</param>
        public WorkerProvisioner(WorkerBase<T> worker, WorkerProvisioningOptions options, Func<string, T?> parseTemplate,
            Action<IReadOnlyList<CredentialKey>, IReadOnlyCollection<Guid>>? applyKeys = null, HttpClient? http = null, Action<string>? log = null)
        {
            _worker = worker ?? throw new ArgumentNullException(nameof(worker));
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _parseTemplate = parseTemplate ?? throw new ArgumentNullException(nameof(parseTemplate));
            _applyKeys = applyKeys;
            _http = http;
            _log = log;
            _publicKeys = (options.PublicKeys ?? Array.Empty<string>())
                .Where(k => !string.IsNullOrWhiteSpace(k))
                .Select(k => k.TrimStart().StartsWith("-----BEGIN", StringComparison.Ordinal) ? k : File.ReadAllText(k))
                .ToList();
            if (!string.IsNullOrEmpty(options.Server) && string.IsNullOrEmpty(options.Token))
            {
                throw new ArgumentException("A provisioning server needs the worker's provisioning token.", nameof(options));
            }
            if (!string.IsNullOrEmpty(options.Server) && http == null)
            {
                throw new ArgumentException("A provisioning server needs an HttpClient.", nameof(http));
            }
        }

        public WorkerProvisioningStatus Status
        {
            get
            {
                lock (_state)
                {
                    return new WorkerProvisioningStatus
                    {
                        Revision = _status.Revision,
                        GeneratedUtc = _status.GeneratedUtc,
                        LastSyncUtc = _status.LastSyncUtc,
                        LastAppliedUtc = _status.LastAppliedUtc,
                        LastError = _status.LastError,
                        SyncPending = Volatile.Read(ref _pending) != 0,
                        Templates = _status.Templates,
                        Keys = _status.Keys,
                    };
                }
            }
        }

        /// <summary>
        /// Asks for a sync (e.g. <c>POST /provisioning/sync</c>): the bundle is read again soon. When the worker waits for idleness and is
        /// busy, the answer says so (the sync stays pending).
        /// </summary>
        public WorkerSyncRequestResult RequestSync()
        {
            Interlocked.Exchange(ref _pending, 1);
            _signal.Release();
            var busy = _options.ApplyMode == WorkerProvisioningApplyMode.WhenIdle && _worker.ActiveProcessCount > 0;
            return new WorkerSyncRequestResult { Busy = busy, RetryAfterSeconds = busy ? _options.BusyRetryAfterSeconds : 0 };
        }

        /// <summary>Syncs at start, then on each request and every <see cref="WorkerProvisioningOptions.IntervalSeconds"/>, until cancelled.</summary>
        public async Task RunAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                Interlocked.Exchange(ref _pending, 0);
                try
                {
                    await WaitForIdleAsync(cancellationToken).ConfigureAwait(false);
                    await SyncAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    // Kept for the status; the former bundle stays applied
                    _log?.Invoke("Provisioning sync failed: " + ex.Message);
                }
                try
                {
                    if (_options.IntervalSeconds > 0)
                    {
                        await _signal.WaitAsync(TimeSpan.FromSeconds(_options.IntervalSeconds), cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await _signal.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                // Requests made meanwhile are served by this one sync
                while (_signal.CurrentCount > 0)
                {
                    _signal.Wait(0);
                }
            }
        }

        private async Task WaitForIdleAsync(CancellationToken cancellationToken)
        {
            if (_options.ApplyMode != WorkerProvisioningApplyMode.WhenIdle)
            {
                return;
            }
            var until = DateTime.UtcNow.AddSeconds(_options.MaxIdleWaitSeconds);
            while (_worker.ActiveProcessCount > 0 && DateTime.UtcNow < until)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>Reads the bundle once and applies it when it changed; true when applied. Throws (and records) a refused or unreachable bundle.</summary>
        public async Task<bool> SyncAsync(CancellationToken cancellationToken = default)
        {
            await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // A template changed between the manifest and its content: read the manifest again, once
                for (var attempt = 1; ; attempt++)
                {
                    try
                    {
                        var json = await ReadAsync(cancellationToken).ConfigureAwait(false);
                        if (json == null)
                        {
                            Record(null);
                            return false;
                        }
                        var document = WorkerBundleReader.Read(json, _publicKeys);
                        if (IsApplied(document.Manifest))
                        {
                            Record(null);
                            return false;
                        }
                        var contents = await ResolveContentsAsync(document, cancellationToken).ConfigureAwait(false);
                        if (contents == null && attempt < 2)
                        {
                            continue;
                        }
                        if (contents == null)
                        {
                            throw new WorkerBundleException("Templates keep changing while the bundle is read: it will be read again later.");
                        }
                        var applied = Apply(document.Manifest, contents);
                        Record(null);
                        return applied;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                    {
                        Record(ex.Message);
                        throw;
                    }
                }
            }
            finally
            {
                _sync.Release();
            }
        }

        private bool IsApplied(WorkerBundle manifest)
        {
            lock (_state)
            {
                return manifest.Revision == _status.Revision;
            }
        }

        /// <summary>
        /// The parsed content of every template of the manifest: those already applied, from a downloaded bundle, or fetched by hash; each
        /// checked against its hash. Null when the server no longer has one (changed since the manifest).
        /// </summary>
        private async Task<Dictionary<string, T>?> ResolveContentsAsync(WorkerBundleDocument document, CancellationToken cancellationToken)
        {
            var resolved = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
            foreach (var template in document.Manifest.Templates)
            {
                if (resolved.ContainsKey(template.Sha256))
                {
                    continue;
                }
                lock (_state)
                {
                    if (_contents.TryGetValue(template.Sha256, out var known))
                    {
                        resolved[template.Sha256] = known;
                        continue;
                    }
                }
                string? content = null;
                if (document.Contents != null)
                {
                    if (!document.Contents.TryGetValue(template.Sha256, out content))
                    {
                        throw new WorkerBundleException($"The bundle file lacks the content of template {template.Id}.");
                    }
                }
                else
                {
                    content = await FetchContentAsync(template, cancellationToken).ConfigureAwait(false);
                    if (content == null)
                    {
                        return null;
                    }
                }
                WorkerBundleReader.CheckContent(template, content);
                resolved[template.Sha256] = Parse(template, content);
            }
            return resolved;
        }

        private T Parse(WorkerBundleTemplate template, string content)
        {
            T? parsed;
            try
            {
                parsed = _parseTemplate(content);
            }
            catch (Exception ex)
            {
                throw new WorkerBundleException($"Template {template.Id} cannot be read: {ex.Message}");
            }
            return parsed ?? throw new WorkerBundleException($"Template {template.Id} is empty.");
        }

        /// <summary>A template content by its hash; null when the server no longer has it (404).</summary>
        private async Task<string?> FetchContentAsync(WorkerBundleTemplate template, CancellationToken cancellationToken)
        {
            var path = TemplatePath + template.Id.ToString("D") + "/" + template.Sha256;
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(new Uri(_options.Server!.TrimEnd('/') + "/"), path));
            request.Headers.Add(TokenHeader, _options.Token);
            using var response = await _http!.SendAsync(request, cancellationToken).ConfigureAwait(false);
            switch (response.StatusCode)
            {
                case HttpStatusCode.NotFound:
                    return null;
                case HttpStatusCode.Unauthorized:
                    throw new WorkerBundleException("The server refused the provisioning token (revoked or replaced): give the worker its new token.");
                case HttpStatusCode.OK:
#if NET
                    return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
#else
                    return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
#endif
                default:
                    throw new WorkerBundleException($"The server answered {(int)response.StatusCode} {response.ReasonPhrase} for template {template.Id}.");
            }
        }

        private void Record(string? error)
        {
            lock (_state)
            {
                _status.LastSyncUtc = DateTime.UtcNow;
                _status.LastError = error;
            }
        }

        /// <summary>The envelope JSON; null when the server answers it did not change (304).</summary>
        private async Task<string?> ReadAsync(CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(_options.Server))
            {
                if (string.IsNullOrEmpty(_options.BundleFile) || !File.Exists(_options.BundleFile))
                {
                    throw new WorkerBundleException($"The bundle file `{_options.BundleFile}` does not exist.");
                }
                return File.ReadAllText(_options.BundleFile);
            }
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(new Uri(_options.Server!.TrimEnd('/') + "/"), BundlePath));
            request.Headers.Add(TokenHeader, _options.Token);
            string? revision;
            lock (_state)
            {
                revision = _status.Revision;
            }
            if (revision != null)
            {
                request.Headers.TryAddWithoutValidation("If-None-Match", "\"" + revision + "\"");
            }
            using var response = await _http!.SendAsync(request, cancellationToken).ConfigureAwait(false);
            switch (response.StatusCode)
            {
                case HttpStatusCode.NotModified:
                    return null;
                case HttpStatusCode.Unauthorized:
                    throw new WorkerBundleException("The server refused the provisioning token (revoked or replaced): give the worker its new token.");
                case HttpStatusCode.OK:
#if NET
                    return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
#else
                    return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
#endif
                default:
                    throw new WorkerBundleException($"The server answered {(int)response.StatusCode} {response.ReasonPhrase}.");
            }
        }

        /// <summary>
        /// Applies a checked manifest with the template contents it names (raw JSON by SHA-256, each checked); false when it is the one
        /// already applied. For a downloaded bundle read another way, or tests.
        /// </summary>
        public bool Apply(WorkerBundle bundle, IReadOnlyDictionary<string, string> contents)
        {
            if (bundle == null) throw new ArgumentNullException(nameof(bundle));
            if (contents == null) throw new ArgumentNullException(nameof(contents));
            var parsed = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
            foreach (var template in bundle.Templates)
            {
                if (!parsed.ContainsKey(template.Sha256))
                {
                    if (!contents.TryGetValue(template.Sha256, out var content))
                    {
                        throw new WorkerBundleException($"The content of template {template.Id} is missing.");
                    }
                    WorkerBundleReader.CheckContent(template, content);
                    parsed[template.Sha256] = Parse(template, content);
                }
            }
            return Apply(bundle, parsed);
        }

        private bool Apply(WorkerBundle bundle, Dictionary<string, T> parsed)
        {
            if (!string.IsNullOrEmpty(_options.FragmentType) && !string.Equals(bundle.FragmentType, _options.FragmentType, StringComparison.OrdinalIgnoreCase))
            {
                throw new WorkerBundleException($"The bundle is for {bundle.FragmentType} workers, not {_options.FragmentType}.");
            }
            lock (_state)
            {
                if (bundle.Revision == _status.Revision)
                {
                    return false;
                }
                // Never back to an older bundle (a replayed or stale file)
                if (_status.GeneratedUtc != null && bundle.GeneratedUtc < _status.GeneratedUtc)
                {
                    throw new WorkerBundleException($"The bundle was generated on {bundle.GeneratedUtc:u}, before the one applied ({_status.GeneratedUtc:u}).");
                }

                var templates = new List<TemplateContainer<T>>();
                foreach (var template in bundle.Templates)
                {
                    var container = new TemplateContainer<T> { Id = template.Id.ToString(), Revision = template.Revision, Content = parsed[template.Sha256] };
                    foreach (var variant in template.Variants)
                    {
                        container.Variants.Add(new TemplateVariant { Code = variant.Code, Parameters = variant.Parameters });
                    }
                    templates.Add(container);
                }
                var ids = new HashSet<string>(templates.Select(t => t.Id));
                _worker.ApplyTemplates(templates, _templateIds.Where(id => !ids.Contains(id)).ToList());
                var keyIds = new HashSet<Guid>(bundle.Keys.Select(k => k.Id));
                _applyKeys?.Invoke(bundle.Keys, _keyIds.Where(id => !keyIds.Contains(id)).ToList());
                _templateIds = ids;
                _keyIds = keyIds;
                _contents = new Dictionary<string, T>(parsed, StringComparer.OrdinalIgnoreCase);
                _status.Revision = bundle.Revision;
                _status.GeneratedUtc = bundle.GeneratedUtc;
                _status.LastAppliedUtc = DateTime.UtcNow;
                _status.Templates = templates.Count;
                _status.Keys = bundle.Keys.Count;
            }
            _log?.Invoke($"Provisioning bundle {bundle.Revision.Substring(0, Math.Min(12, bundle.Revision.Length))} applied: {bundle.Templates.Count} templates, {bundle.Keys.Count} keys.");
            return true;
        }
    }
}
