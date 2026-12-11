/** Encodings in which a job token could appear in scanner output or reports. */
export function secretForms(token: string): string[] {
  if (token.length === 0) {
    return [];
  }
  const forms = new Set<string>([
    token,
    Buffer.from(token, 'utf8').toString('base64'),
    // Basic authorization header form used with personal access tokens.
    Buffer.from(`:${token}`, 'utf8').toString('base64'),
    encodeURIComponent(token),
  ]);
  return [...forms];
}

// Control characters except tab and newline.
const CONTROL_CHARACTERS = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/g;
const COMMAND_PREFIX = /##(?:vso)?\[/gi;

/** Makes untrusted child text inert for agent logs and diagnostic files. */
export function sanitizeText(text: string, secrets: readonly string[]): string {
  // Strip before masking so removed characters cannot split a secret past the mask.
  let out = text.replace(CONTROL_CHARACTERS, '');
  let previous: string;
  do {
    previous = out;
    out = out.replace(COMMAND_PREFIX, '');
  } while (out !== previous);
  for (const secret of secrets) {
    if (secret.length > 0) {
      out = out.split(secret).join('***');
    }
  }
  return out;
}
