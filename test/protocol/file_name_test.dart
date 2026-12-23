import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:quick_drop/src/protocol/session.dart';

void main() {
  test('strips directories, control characters and leading dots', () {
    expect(sanitizeFileName('../../etc/passwd'), 'passwd');
    expect(sanitizeFileName(r'..\..\evil.txt'), 'evil.txt');
    expect(sanitizeFileName('.hidden'), 'hidden');
    expect(sanitizeFileName('a:b\u0001c.txt'), 'a_b_c.txt');
    expect(sanitizeFileName('..'), 'File');
  });

  test('keeps short names unchanged', () {
    expect(sanitizeFileName('Photo 2026.jpg'), 'Photo 2026.jpg');
    expect(sanitizeFileName('日本語.pdf'), '日本語.pdf');
  });

  test('limits long names by UTF-8 bytes and keeps the extension', () {
    final name = sanitizeFileName('${'日本語のファイル名' * 30}.jpg');
    expect(utf8.encode(name).length, lessThanOrEqualTo(maxFileNameBytes));
    expect(name, endsWith('.jpg'));
    expect(name, startsWith('日本語'));
  });

  test('does not split multi-byte characters when truncating', () {
    final name = sanitizeFileName('${'😀' * 100}.png');
    expect(utf8.encode(name).length, lessThanOrEqualTo(maxFileNameBytes));
    expect(() => utf8.decode(utf8.encode(name)), returnsNormally);
    expect(name, endsWith('.png'));
  });

  test('handles an absurdly long extension without throwing', () {
    final name = sanitizeFileName('a.${'b' * 300}');
    expect(utf8.encode(name).length, lessThanOrEqualTo(maxFileNameBytes));
    expect(name, startsWith('a.bbb'));
  });
}
