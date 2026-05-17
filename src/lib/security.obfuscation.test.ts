import { describe, it, expect } from 'vitest';
import { validateInput } from './security.js';

describe('Base64 Obfuscation Hardening', () => {
  it('should detect Base64 even with ignored punctuation', () => {
    // SGVsbG8gV29ybGQ= (Hello World)
    // Node.js ignores '.' so 'S.G.V.s.b.G.8.g.V.2.9.y.b.G.Q.=' also decodes to 'Hello World'
    const obfuscatedB64 = 'S.G.V.s.b.G.8.g.V.2.9.y.b.G.Q.=';
    expect(() => validateInput(obfuscatedB64)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  });

  it('should detect embedded Base64 with ignored characters', () => {
    const input = 'Check this out: S,G,V,s,b,G,8,g,V,2,9,y,b,G,Q,= more text';
    expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Embedded Base64 encoded content is prohibited.');
  });

  it('should detect Base64 with other ignored symbols', () => {
    // "Hello World" with various ignored characters
    const obfuscated = 'S G!V@s#b$G%8^g&V*2(9)y[b]G{Q}<>~`^"\'';
    expect(() => validateInput(obfuscated)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  });

  it('should detect Base64 obfuscated with emojis and non-Latin scripts', () => {
    // SGVsbG8= is Hello
    // S🚀G漢VsbG8=
    const input = 'S🚀G漢VsbG8=';
    expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  });
});
