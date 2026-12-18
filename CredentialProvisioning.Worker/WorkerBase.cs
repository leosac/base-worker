using Leosac.CredentialProvisioning.Core.Contexts;
using Leosac.CredentialProvisioning.Core.Models;

namespace Leosac.CredentialProvisioning.Worker
{
    public abstract class WorkerBase<T>
    {
        protected readonly IList<TemplateContainer<T>> _templates = new List<TemplateContainer<T>>();

        public WorkerBase()
        {

        }

        public IDictionary<string, CredentialProcess<T>> Processes { get; private set; } = new Dictionary<string, CredentialProcess<T>>();

        public WorkerQueue Queue { get; private set; } = new WorkerQueue();

        public void LoadTemplate(string templateId, string template, long? revision = null)
        {
            var tpl = System.Text.Json.JsonSerializer.Deserialize<T>(template);
            if (tpl != null)
            {
                LoadTemplate(templateId, tpl, revision);
            }
        }

        public void LoadTemplate(string templateId, T template, long? revision = null)
        {
            lock (_templates)
            {
                var oldtpl = _templates.Where(t => t.Id == templateId).FirstOrDefault();
                if (oldtpl != null)
                {
                    _templates.Remove(oldtpl);
                }

                _templates.Add(new TemplateContainer<T>()
                {
                    Id = templateId,
                    Revision = revision ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    Content = template
                });
            }
        }

        public void LoadTemplateVariant(string templateId, string variantCode, CredentialFragmentTemplateParameter[]? parameters)
        {
            lock (_templates)
            {
                var tpl = _templates.Where(t => t.Id == templateId).FirstOrDefault();
                if (tpl == null)
                    throw new InvalidOperationException($"Cannot load variant for template {templateId} because the template is not loaded");

                var oldVariant = tpl.Variants.FirstOrDefault(v => v.Code == variantCode);
                if (oldVariant != null)
                {
                    tpl.Variants.Remove(oldVariant);
                }
                tpl.Variants.Add(new TemplateVariant()
                {
                    Code = variantCode,
                    Parameters = parameters
                });
            }
        }

        public T? GetTemplate(string templateId, long? revision = null)
        {
            var tpl = _templates.Where(t => t.Id == templateId).FirstOrDefault();
            if (tpl != null)
            {
                if (revision == null || tpl.Revision >= revision)
                    return tpl.Content;
            }

            return default;
        }

        public CredentialFragmentTemplateParameter[]? GetTemplateVariantParameters(string templateId, string variantCode)
        {
            lock (_templates)
            {
                var tpl = _templates.FirstOrDefault(t => t.Id == templateId);
                if (tpl != null)
                {
                    return tpl.Variants?.Where(v => v.Code == variantCode).Select(v => v.Parameters).FirstOrDefault();
                }
                return null;
            }
        }

        public string[] GetTemplates()
        {
            return _templates.Select(t => t.Id).ToArray();
        }

        protected CredentialContext<T> CreateCredentialContext(string templateId, T template, WorkerCredentialBase credential)
        {
            return CreateCredentialContext(templateId, template, new[] { credential });
        }

        protected abstract CredentialContext<T> CreateCredentialContext(string templateId, T template, IList<WorkerCredentialBase> credentials);

        /// <summary>
        /// Create the credential context with the template variant parameters.
        /// </summary>
        /// <remarks>
        /// Override it to use the parameters, the default implementation ignores them for backward compatibility.
        /// </remarks>
        protected virtual CredentialContext<T> CreateCredentialContext(string templateId, T template, IList<WorkerCredentialBase> credentials, CredentialFragmentTemplateParameter[]? parameters)
        {
            return CreateCredentialContext(templateId, template, credentials);
        }

        protected abstract CredentialProcess<T> CreateProcess();

        public CredentialProcess<T> InitializeProcess(string templateId, WorkerCredentialBase credential)
        {
            return InitializeProcess(templateId, new[] { credential });
        }

        public CredentialProcess<T> InitializeProcess(string templateId, IList<WorkerCredentialBase> credentials)
        {
            return InitializeProcess(templateId, credentials, null);
        }

        public CredentialProcess<T> InitializeProcess(string templateId, IList<WorkerCredentialBase> credentials, string? variantCode)
        {
            CredentialFragmentTemplateParameter[]? parameters = null;
            if (!string.IsNullOrEmpty(variantCode))
            {
                parameters = GetTemplateVariantParameters(templateId, variantCode);
            }

            var process = CreateProcess();
            process.CredentialContext = CreateCredentialContext(templateId, GetTemplate(templateId), credentials, parameters);
            Processes.Add(process.Id, process);
            return process;
        }

        public CredentialProcess<T>? InitializeProcess(string itemId)
        {
            var item = Queue.Get(itemId);
            if (item == null)
            {
                return null;
            }
            
            var process = InitializeProcess(item.TemplateId, new[] { item.Credential }, item.VariantCode);
            process.CredentialCompleted += (sender, e) =>
            {
                return Task.Run(() =>
                {
                    if (e != null)
                    {
                        // Be sure the data on item queue is up to date (worker implementation could have worked on copies)
                        if (item.Credential.Data is IDictionary<string, object> data)
                        {
                            foreach (var key in e.Keys)
                            {
                                if (data.ContainsKey(key))
                                {
                                    data[key] = e[key];
                                }
                            }
                        }
                    }
                });
            };
            process.ProcessCompleted += (sender, e) =>
            {
                if (e == ProvisioningState.Completed)
                {
                    item.CompletionToken = GenerateCompletionToken(item.Credential.Data as IDictionary<string, object>);
                }

                return Task.Run(() => {
                    Queue.ScheduleRemove(itemId);
                });
            };
            return process;
        }

        protected virtual string? GenerateCompletionToken(IDictionary<string, object> data)
        {
            return null;
        }
    }
}
