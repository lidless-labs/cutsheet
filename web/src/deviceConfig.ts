// Collector config keys that the device form edits directly. Any other stored
// key (for example unifi_os or eero base_url) has no form input and must be
// sent back unchanged on edit. Dropping it would change how the collector
// connects, and the server then asks for the credential again.
const FORM_KEYS: Record<string, readonly string[]> = {
  file: ["path"],
  ssh: ["host", "port", "username", "password", "private_key", "preset", "command", "host_key", "insecure_ignore_host_key"],
  unifi: ["url", "site", "username", "password", "insecure_tls"],
  eero: ["session_token", "network_id"],
};

// withUnmanagedConfig returns the edited config plus every stored key the form
// does not manage. A form-managed key left empty stays absent. A collector
// type change starts from the edited config only.
export function withUnmanagedConfig(
  storedType: string,
  editedType: string,
  stored: Record<string, unknown>,
  edited: Record<string, unknown>,
): Record<string, unknown> {
  if (storedType !== editedType) {
    return edited;
  }
  const managed = new Set(FORM_KEYS[editedType] ?? []);
  const kept: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(stored)) {
    if (!managed.has(key)) {
      kept[key] = value;
    }
  }
  return { ...kept, ...edited };
}
