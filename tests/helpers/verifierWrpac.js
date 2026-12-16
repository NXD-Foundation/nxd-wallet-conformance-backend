import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Exercise the real material loader without requiring a deployment signing key.
export function useTestWrpac() {
  let directory;
  const previous = {};
  before(() => {
    directory = mkdtempSync(join(tmpdir(), 'verifier-wrpac-'));
    const openssl = (...args) => execFileSync('openssl', args, { cwd: directory, stdio: 'pipe' });
    const issue = (name, subject, issuer, extensions) => {
      openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-keyout', name + '.key', '-subj', subject, '-out', name + '.csr');
      writeFileSync(join(directory, name + '.ext'), extensions);
      openssl('x509', '-req', '-in', name + '.csr', '-out', name + '.pem', '-extfile', name + '.ext',
        ...(issuer ? ['-CA', issuer + '.pem', '-CAkey', issuer + '.key', '-CAcreateserial'] : ['-signkey', name + '.key']));
    };
    issue('root', '/CN=Test root', null, 'basicConstraints=critical,CA:TRUE');
    issue('ca', '/CN=Test WRPAC CA', 'root', 'basicConstraints=critical,CA:TRUE');
    issue('leaf', '/O=University of the Aegean/OU=4c3ecfb0-76ff-4eea-8e51-c8fac931e186/CN=Test verifier/organizationIdentifier=VATEL-090264862',
      'ca', 'keyUsage=critical,digitalSignature\nsubjectAltName=DNS:dev-i4mlab.aegean.gr');
    for (const [key, file] of Object.entries({
      TRUST_WRPAC_CERT_PATH: 'leaf.pem', TRUST_WRPAC_KEY_PATH: 'leaf.key', TRUST_WRPAC_CA_PATH: 'ca.pem',
    })) {
      previous[key] = process.env[key];
      process.env[key] = join(directory, file);
    }
  });
  after(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    if (directory) rmSync(directory, { recursive: true, force: true });
  });
}
