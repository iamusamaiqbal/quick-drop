import 'dart:async';
import 'dart:collection';
import 'dart:io';
import 'dart:typed_data';

/// Largest single frame we accept. File chunks are far smaller than this.
const int maxFrameLength = 5 * 1024 * 1024;

class ProtocolException implements Exception {
  ProtocolException(this.message);
  final String message;
  @override
  String toString() => 'ProtocolException: $message';
}

class ConnectionClosedException implements Exception {
  @override
  String toString() => 'Connection closed';
}

/// Length-prefixed (4-byte big-endian) frames over a TCP socket, with a
/// pull-style `read()` so protocol code can be written as linear async code.
class FrameConnection {
  FrameConnection(this.socket) {
    socket.setOption(SocketOption.tcpNoDelay, true);
    _sub = socket.listen(
      _onData,
      onError: (Object e) => _close(e),
      onDone: () => _close(ConnectionClosedException()),
      cancelOnError: true,
    );
  }

  final Socket socket;
  late final StreamSubscription<Uint8List> _sub;
  final BytesBuilder _buffer = BytesBuilder(copy: false);
  Uint8List _pending = Uint8List(0);
  final Queue<Uint8List> _frames = Queue();
  final Queue<Completer<Uint8List>> _waiters = Queue();
  Object? _closedError;
  bool _closed = false;

  /// Set while [flush] is running. The socket rejects writes during that time,
  /// so frames written meanwhile wait in [_heldBack].
  Completer<void>? _flushing;
  final List<List<int>> _heldBack = [];

  bool get isClosed => _closed;

  String get remoteAddress {
    try {
      return socket.remoteAddress.address;
    } catch (_) {
      return '?';
    }
  }

  void _onData(Uint8List data) {
    _buffer.add(_pending);
    _buffer.add(data);
    var bytes = _buffer.takeBytes();
    var offset = 0;
    while (bytes.length - offset >= 4) {
      final len = (bytes[offset] << 24) |
          (bytes[offset + 1] << 16) |
          (bytes[offset + 2] << 8) |
          bytes[offset + 3];
      if (len < 0 || len > maxFrameLength) {
        _close(ProtocolException('frame too large ($len bytes)'));
        return;
      }
      if (bytes.length - offset - 4 < len) break;
      final frame = Uint8List.fromList(
          Uint8List.sublistView(bytes, offset + 4, offset + 4 + len));
      offset += 4 + len;
      if (_waiters.isNotEmpty) {
        _waiters.removeFirst().complete(frame);
      } else {
        _frames.add(frame);
      }
    }
    _pending = offset == 0
        ? bytes
        : Uint8List.fromList(Uint8List.sublistView(bytes, offset));
    // Simple back-pressure: pause the socket if the consumer falls behind.
    if (_frames.length > 64 && !_sub.isPaused) _sub.pause();
  }

  Future<Uint8List> read({Duration? timeout}) {
    if (_frames.isNotEmpty) {
      final f = _frames.removeFirst();
      if (_frames.length < 16 && _sub.isPaused) _sub.resume();
      return Future.value(f);
    }
    if (_closed) return Future.error(_closedError ?? ConnectionClosedException());
    final c = Completer<Uint8List>();
    _waiters.add(c);
    if (_sub.isPaused) _sub.resume();
    if (timeout != null) {
      return c.future.timeout(timeout, onTimeout: () {
        _waiters.remove(c);
        throw TimeoutException('Timed out waiting for the other device');
      });
    }
    return c.future;
  }

  /// Queues [frame] for sending. Safe to call while a [flush] is running:
  /// frames always go out in the order they were written. Encrypted frames
  /// carry sequence numbers, so losing or reordering one ends the connection.
  void write(List<int> frame) {
    if (_closed) throw ConnectionClosedException();
    if (_flushing != null) {
      _heldBack.add(frame);
      return;
    }
    _writeNow(frame);
  }

  void _writeNow(List<int> frame) {
    final len = frame.length;
    final header = Uint8List(4)
      ..[0] = (len >> 24) & 0xff
      ..[1] = (len >> 16) & 0xff
      ..[2] = (len >> 8) & 0xff
      ..[3] = len & 0xff;
    socket.add(header);
    socket.add(frame);
  }

  Future<void> flush() async {
    while (_flushing != null) {
      await _flushing!.future;
    }
    if (_closed) return;
    final done = _flushing = Completer<void>();
    try {
      await socket.flush();
    } catch (e) {
      _close(e);
      rethrow;
    } finally {
      _flushing = null;
      if (!_closed) _heldBack.forEach(_writeNow);
      _heldBack.clear();
      done.complete();
    }
  }

  void _close(Object error) {
    if (_closed) return;
    _closed = true;
    _closedError = error;
    while (_waiters.isNotEmpty) {
      _waiters.removeFirst().completeError(error);
    }
  }

  Future<void> close() async {
    // Let a running flush finish so frames held back during it (a final
    // CANCEL or DISCONNECTION) still go out.
    final flushing = _flushing;
    if (flushing != null) {
      try {
        await flushing.future.timeout(const Duration(seconds: 2));
      } catch (_) {}
    }
    _close(ConnectionClosedException());
    try {
      await socket.flush().timeout(const Duration(seconds: 2));
    } catch (_) {}
    try {
      await socket.close().timeout(const Duration(seconds: 2));
    } catch (_) {}
    socket.destroy();
    await _sub.cancel();
  }
}
