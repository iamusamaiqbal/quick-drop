// UKEY2 handshake (https://github.com/google/ukey2) with P-256 / SHA-512, and
// the key schedule that Quick Share derives from it.

import 'dart:convert';
import 'dart:typed_data';

import '../proto/securemessage.pb.dart' as sm;
import '../proto/ukey.pb.dart' as uk;
import 'crypto.dart';
import 'frame_io.dart';

const String nextProtocol = 'AES_256_CBC-HMAC_SHA256';

/// Keys produced by a completed handshake.
class SessionKeys {
  SessionKeys({
    required this.encryptKey,
    required this.decryptKey,
    required this.sendHmacKey,
    required this.receiveHmacKey,
    required this.authKey,
  });

  final Uint8List encryptKey;
  final Uint8List decryptKey;
  final Uint8List sendHmacKey;
  final Uint8List receiveHmacKey;

  /// The UKEY2 authentication string; source of the PIN and of the QR
  /// handshake signature.
  final Uint8List authKey;

  String get pin => pinFromAuthKey(authKey);
}

/// Quick Share's 4-digit PIN derived from the UKEY2 auth string.
///
/// Google's reference implementations (Java, C++) use a truncating `%`, whose
/// result keeps the sign of the dividend. Dart's `%` is Euclidean (never
/// negative), so we must use `remainder()` here; otherwise about half of all
/// handshakes would show a different PIN than the phone does.
String pinFromAuthKey(List<int> authKey) {
  var hash = 0;
  var multiplier = 1;
  for (final b in authKey) {
    final signed = b > 127 ? b - 256 : b;
    hash = (hash + signed * multiplier).remainder(9973);
    multiplier = (multiplier * 31).remainder(9973);
  }
  return hash.abs().toString().padLeft(4, '0');
}

Uint8List encodeGenericPublicKey(P256KeyPair kp) {
  final key = sm.GenericPublicKey()
    ..type = sm.PublicKeyType.EC_P256
    ..ecP256PublicKey = (sm.EcP256PublicKey()
      ..x = bigIntToTwosComplement(kp.x)
      ..y = bigIntToTwosComplement(kp.y));
  return key.writeToBuffer();
}

P256PublicKeyBytes decodeGenericPublicKey(List<int> bytes) {
  final key = sm.GenericPublicKey.fromBuffer(bytes);
  if (key.type != sm.PublicKeyType.EC_P256 || !key.hasEcP256PublicKey()) {
    throw ProtocolException('unsupported public key type');
  }
  return P256PublicKeyBytes(key.ecP256PublicKey.x, key.ecP256PublicKey.y);
}

class P256PublicKeyBytes {
  P256PublicKeyBytes(this.x, this.y);
  final List<int> x;
  final List<int> y;
}

SessionKeys _deriveKeys({
  required P256KeyPair local,
  required P256PublicKeyBytes peer,
  required List<int> clientInitBytes,
  required List<int> serverInitBytes,
  required bool isServer,
}) {
  final peerKey = p256PublicKeyFromXY(peer.x, peer.y);
  final dhs = sha256(local.sharedSecret(peerKey));
  final info = [...clientInitBytes, ...serverInitBytes];
  final authString = hkdfSha256(
      ikm: dhs, salt: utf8.encode('UKEY2 v1 auth'), info: info, length: 32);
  final nextSecret = hkdfSha256(
      ikm: dhs, salt: utf8.encode('UKEY2 v1 next'), info: info, length: 32);

  final d2dSalt = sha256(utf8.encode('D2D'));
  final d2dClient = hkdfSha256(
      ikm: nextSecret, salt: d2dSalt, info: utf8.encode('client'), length: 32);
  final d2dServer = hkdfSha256(
      ikm: nextSecret, salt: d2dSalt, info: utf8.encode('server'), length: 32);

  final smSalt = sha256(utf8.encode('SecureMessage'));
  Uint8List derive(List<int> ikm, String info) =>
      hkdfSha256(ikm: ikm, salt: smSalt, info: utf8.encode(info), length: 32);

  final clientEnc = derive(d2dClient, 'ENC:2');
  final clientSig = derive(d2dClient, 'SIG:1');
  final serverEnc = derive(d2dServer, 'ENC:2');
  final serverSig = derive(d2dServer, 'SIG:1');

  return isServer
      ? SessionKeys(
          encryptKey: serverEnc,
          sendHmacKey: serverSig,
          decryptKey: clientEnc,
          receiveHmacKey: clientSig,
          authKey: authString)
      : SessionKeys(
          encryptKey: clientEnc,
          sendHmacKey: clientSig,
          decryptKey: serverEnc,
          receiveHmacKey: serverSig,
          authKey: authString);
}

Uint8List _wrap(uk.Ukey2Message_Type type, List<int> data) => (uk.Ukey2Message()
      ..messageType = type
      ..messageData = data)
    .writeToBuffer();

void _sendAlert(FrameConnection conn, uk.Ukey2Alert_AlertType type, String msg) {
  try {
    conn.write(_wrap(
        uk.Ukey2Message_Type.ALERT,
        (uk.Ukey2Alert()
              ..type = type
              ..errorMessage = msg)
            .writeToBuffer()));
  } catch (_) {}
}

/// Server (receiver) side. Reads ClientInit, sends ServerInit, reads
/// ClientFinished.
Future<SessionKeys> ukey2Server(FrameConnection conn, {Duration? timeout}) async {
  final clientInitBytes = await conn.read(timeout: timeout);
  final clientInitMsg = uk.Ukey2Message.fromBuffer(clientInitBytes);
  if (clientInitMsg.messageType != uk.Ukey2Message_Type.CLIENT_INIT) {
    _sendAlert(conn, uk.Ukey2Alert_AlertType.BAD_MESSAGE_TYPE, 'expected client init');
    throw ProtocolException('expected UKEY2 ClientInit');
  }
  final clientInit = uk.Ukey2ClientInit.fromBuffer(clientInitMsg.messageData);
  if (clientInit.version != 1) {
    _sendAlert(conn, uk.Ukey2Alert_AlertType.BAD_VERSION, 'version');
    throw ProtocolException('unsupported UKEY2 version ${clientInit.version}');
  }
  if (clientInit.random.length != 32) {
    _sendAlert(conn, uk.Ukey2Alert_AlertType.BAD_RANDOM, 'random');
    throw ProtocolException('bad UKEY2 random');
  }
  final commitment = clientInit.cipherCommitments
      .where((c) => c.handshakeCipher == uk.Ukey2HandshakeCipher.P256_SHA512)
      .map((c) => c.commitment)
      .firstOrNull;
  if (commitment == null) {
    _sendAlert(conn, uk.Ukey2Alert_AlertType.BAD_HANDSHAKE_CIPHER, 'cipher');
    throw ProtocolException('peer does not offer P256_SHA512');
  }
  if (clientInit.nextProtocol != nextProtocol) {
    _sendAlert(conn, uk.Ukey2Alert_AlertType.BAD_NEXT_PROTOCOL, 'next protocol');
    throw ProtocolException('unsupported next protocol ${clientInit.nextProtocol}');
  }

  final local = P256KeyPair.generate();
  final serverInitBytes = _wrap(
      uk.Ukey2Message_Type.SERVER_INIT,
      (uk.Ukey2ServerInit()
            ..version = 1
            ..random = randomBytes(32)
            ..handshakeCipher = uk.Ukey2HandshakeCipher.P256_SHA512
            ..publicKey = encodeGenericPublicKey(local))
          .writeToBuffer());
  conn.write(serverInitBytes);
  await conn.flush();

  final clientFinishBytes = await conn.read(timeout: timeout);
  if (!constantTimeEquals(sha512(clientFinishBytes), commitment)) {
    _sendAlert(conn, uk.Ukey2Alert_AlertType.BAD_MESSAGE, 'commitment');
    throw ProtocolException('UKEY2 commitment mismatch');
  }
  final finishMsg = uk.Ukey2Message.fromBuffer(clientFinishBytes);
  if (finishMsg.messageType != uk.Ukey2Message_Type.CLIENT_FINISH) {
    throw ProtocolException('expected UKEY2 ClientFinished');
  }
  final finished = uk.Ukey2ClientFinished.fromBuffer(finishMsg.messageData);
  final peer = decodeGenericPublicKey(finished.publicKey);

  return _deriveKeys(
    local: local,
    peer: peer,
    clientInitBytes: clientInitBytes,
    serverInitBytes: serverInitBytes,
    isServer: true,
  );
}

/// Client (sender) side.
Future<SessionKeys> ukey2Client(FrameConnection conn, {Duration? timeout}) async {
  final local = P256KeyPair.generate();
  final clientFinishBytes = _wrap(uk.Ukey2Message_Type.CLIENT_FINISH,
      (uk.Ukey2ClientFinished()..publicKey = encodeGenericPublicKey(local)).writeToBuffer());

  final clientInitBytes = _wrap(
      uk.Ukey2Message_Type.CLIENT_INIT,
      (uk.Ukey2ClientInit()
            ..version = 1
            ..random = randomBytes(32)
            ..nextProtocol = nextProtocol
            ..cipherCommitments.add(uk.Ukey2ClientInit_CipherCommitment()
              ..handshakeCipher = uk.Ukey2HandshakeCipher.P256_SHA512
              ..commitment = sha512(clientFinishBytes)))
          .writeToBuffer());
  conn.write(clientInitBytes);
  await conn.flush();

  final serverInitBytes = await conn.read(timeout: timeout);
  final serverMsg = uk.Ukey2Message.fromBuffer(serverInitBytes);
  if (serverMsg.messageType == uk.Ukey2Message_Type.ALERT) {
    throw ProtocolException('the other device rejected the secure handshake');
  }
  if (serverMsg.messageType != uk.Ukey2Message_Type.SERVER_INIT) {
    throw ProtocolException('expected UKEY2 ServerInit');
  }
  final serverInit = uk.Ukey2ServerInit.fromBuffer(serverMsg.messageData);
  if (serverInit.version != 1) throw ProtocolException('bad UKEY2 version');
  if (serverInit.handshakeCipher != uk.Ukey2HandshakeCipher.P256_SHA512) {
    throw ProtocolException('unexpected UKEY2 cipher');
  }
  final peer = decodeGenericPublicKey(serverInit.publicKey);

  conn.write(clientFinishBytes);
  await conn.flush();

  return _deriveKeys(
    local: local,
    peer: peer,
    clientInitBytes: clientInitBytes,
    serverInitBytes: serverInitBytes,
    isServer: false,
  );
}
