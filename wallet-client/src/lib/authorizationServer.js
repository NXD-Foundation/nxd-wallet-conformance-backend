// CS-01 §8.2 applies the same selection rule to both offer grants.
export function resolveAuthorizationServerBase(meta, apiBase, grant) {
  const servers = meta.authorization_servers;
  if (servers !== undefined && (!Array.isArray(servers) || !servers.length ||
      servers.some(server => typeof server !== "string" || !server.trim()))) {
    throw new Error("invalid_authorization_server: expected a non-empty authorization_servers list");
  }
  if (!servers || servers.length === 1) {
    if (grant !== undefined && grant !== null) {
      throw new Error("invalid_authorization_server: grant authorization_server requires multiple servers");
    }
    return servers?.[0] ?? meta.credential_issuer ?? apiBase;
  }
  if (!servers.includes(grant)) {
    throw new Error("invalid_authorization_server: grant must select an advertised authorization server");
  }
  return grant;
}
