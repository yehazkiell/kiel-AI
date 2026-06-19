import { validateUrl } from './security.js';
import { describe, it, expect } from 'vitest';

describe('validateUrl homoglyph bypass v2', () => {
  it('should block homoglyph bracket bypass', async () => {
    // \uFF3B = ［, \uFF3D = ］
    const maliciousUrl = 'https://\uFF3B::ffff:127.0.0.1\uFF3D';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block homoglyph authority confusion (@)', async () => {
    // \uFF20 = ＠
    const maliciousUrl = 'https://google.com\uFF20127.0.0.1';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block homoglyph delimiter confusion (/)', async () => {
    // \uFF0F = ／
    const maliciousUrl = 'https://127.0.0.1\uFF0Fgoogle.com';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block homoglyph delimiter confusion (\\)', async () => {
    // \uFF3C = ＼
    const maliciousUrl = 'https://127.0.0.1\uFF3Cgoogle.com';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block homoglyph delimiter confusion (?)', async () => {
    // \uFF1F = ？
    const maliciousUrl = 'https://127.0.0.1\uFF1Fgoogle.com';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block homoglyph delimiter confusion (#)', async () => {
    // \uFF03 = ＃
    const maliciousUrl = 'https://127.0.0.1\uFF03google.com';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block homoglyph port confusion (:)', async () => {
    // \uFF1A = ：
    const maliciousUrl = 'https://127.0.0.1\uFF1A80';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block mixed homoglyphs and standard delimiters', async () => {
    const maliciousUrl = 'https://google.com\uFF0F\uFF20127.0.0.1';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });

  it('should block fullwidth digits in IP', async () => {
    // \uFF11 = １, \uFF12 = ２, \uFF17 = ７, \uFF10 = ０
    const maliciousUrl = 'https://１２７．０．０．１';
    await expect(validateUrl(maliciousUrl)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|Invalid or malformed URL)/);
  });
});
