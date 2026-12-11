import assert from 'node:assert/strict';
import { sanitizeText, secretForms } from '../../src/sanitize';
import { INJECTED_TEXT, TOKEN } from '../support/fakes';

describe('sanitizeText', () => {
  it('derives raw, base64, basic-header and URL-encoded secret forms', () => {
    assert.deepEqual(secretForms(''), []);
    const forms = secretForms('a/b');
    assert.ok(forms.includes('a/b'));
    assert.ok(forms.includes(Buffer.from('a/b').toString('base64')));
    assert.ok(forms.includes(Buffer.from(':a/b').toString('base64')));
    assert.ok(forms.includes('a%2Fb'));
    assert.equal(new Set(secretForms('plain')).size, secretForms('plain').length);
  });

  it('neutralizes logging commands, control characters and secrets', () => {
    const text = `${INJECTED_TEXT}\n##[error]forged\n##v##vso[so[task.complete]x\u001b[31mred\u0007 ${TOKEN.slice(0, 5)}\u0000${TOKEN.slice(5)}\tend`;
    const out = sanitizeText(text, secretForms(TOKEN));
    assert.ok(!/##(vso)?\[/i.test(out));
    assert.ok(!out.includes(TOKEN));
    assert.ok(!out.includes('\u001b'));
    assert.ok(out.includes('***'));
    assert.ok(out.includes('task.setvariable variable=injected]pwned'));
    assert.ok(out.includes('\tend'));
    assert.equal(sanitizeText('##VSO[x', ['']), 'x');
  });
});
