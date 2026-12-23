import 'dart:convert';
import 'dart:typed_data';

import 'package:quick_drop/src/protocol/crypto.dart';
import 'package:quick_drop/src/protocol/ukey2.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List hex(String s) => Uint8List.fromList([
      for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)
    ]);
String toHex(List<int> b) => b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('HKDF-SHA256 matches RFC 5869 test case 1', () {
    final okm = hkdfSha256(
      ikm: hex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'),
      salt: hex('000102030405060708090a0b0c'),
      info: hex('f0f1f2f3f4f5f6f7f8f9'),
      length: 42,
    );
    expect(toHex(okm),
        '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
  });

  test('HMAC-SHA256 matches RFC 4231 test case 2', () {
    final mac = hmacSha256(utf8.encode('Jefe'), utf8.encode('what do ya want for nothing?'));
    expect(toHex(mac), '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
  });

  test('AES-256-CBC round trips and matches NIST SP 800-38A F.2.5 first block', () {
    final key = hex('603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4');
    final iv = hex('000102030405060708090a0b0c0d0e0f');
    final plain = hex('6bc1bee22e409f96e93d7e117393172a');
    final enc = aes256CbcEncrypt(key, iv, plain);
    expect(toHex(enc.sublist(0, 16)), 'f58c4c04d6e5f1ba779eabfb5f7bfbd6');
    expect(aes256CbcDecrypt(key, iv, enc), plain);
  });

  test('ECDH agrees and public keys round-trip through two\'s complement', () {
    final a = P256KeyPair.generate();
    final b = P256KeyPair.generate();
    final bPub = p256PublicKeyFromXY(bigIntToTwosComplement(b.x), bigIntToTwosComplement(b.y));
    final aPub = p256PublicKeyFromXY(bigIntToTwosComplement(a.x), bigIntToTwosComplement(a.y));
    expect(a.sharedSecret(bPub), b.sharedSecret(aPub));
    expect(a.sharedSecret(bPub).length, 32);
  });

  test('rejects points that are not on the curve', () {
    final a = P256KeyPair.generate();
    expect(() => p256PublicKeyFromXY(bigIntToTwosComplement(a.x),
        bigIntToTwosComplement(a.y + BigInt.one)), throwsA(isA<CryptoException>()));
  });

  test('two\'s complement adds a sign byte only when needed', () {
    expect(bigIntToTwosComplement(BigInt.parse('80' * 32, radix: 16)).length, 33);
    expect(bigIntToTwosComplement(BigInt.parse('7f' * 32, radix: 16)).length, 32);
  });

  test('PIN is four digits and stable for a given key', () {
    final key = List<int>.generate(32, (i) => i * 7 % 256);
    final pin = pinFromAuthKey(key);
    expect(pin, matches(RegExp(r'^\d{4}$')));
    expect(pinFromAuthKey(key), pin);
    expect(pinFromAuthKey(List.filled(32, 0)), '0000');
  });

  // Reference values follow Google's Java/C++ implementation, where `%`
  // truncates toward zero and keeps the sign of the running hash.
  test('PIN matches the reference algorithm when the hash goes negative', () {
    // 0xFF is -1 as a signed byte: hash = -1, abs = 1.
    expect(pinFromAuthKey([0xff]), '0001');
    // -128 + (-128 * 31) = -4096.
    expect(pinFromAuthKey([0x80, 0x80]), '4096');
    expect(
        pinFromAuthKey([
          62, 19, 138, 131, 155, 52, 104, 244, 235, 40, 225, 191, 238, 42, 2, 200, //
          239, 193, 17, 116, 27, 236, 40, 125, 235, 7, 76, 79, 30, 57, 119, 165,
        ]),
        '5333');
  });

  test('AES-GCM round trip', () {
    final key = randomBytes(16);
    final iv = randomBytes(12);
    final ct = aesGcmEncrypt(key: key, iv: iv, plain: utf8.encode('Pixel'), aad: [1, 2]);
    expect(utf8.decode(aesGcmDecrypt(key: key, iv: iv, cipherTextAndTag: ct, aad: [1, 2])), 'Pixel');
  });
}
