library;

import 'bridge_telemetry.dart';

/// Internal - not exported. Shields the intake from a host telemetry sink
/// that breaks the "never throw" contract: every call is made inside a
/// try/catch, a thrown line is dropped and counted through [onFailure],
/// and [measure] always runs its body exactly once and returns the body's
/// own outcome - a sink that throws before, around or after the body can
/// neither skip it, run it twice, nor replace its result with the sink's
/// error. The wire behaviour therefore never depends on the sink.
// غلاف داخلي فوق مصرف المضيف: سطر يرمي يُسقط ويُعدّ، والقياس ينفّذ
// جسمه مرة واحدة دائماً ويعيد نتيجة الجسم نفسه — فلا يبقى طلب بلا رد
// لأن المصرف رمى
class GuardedTelemetry extends BridgeTelemetry {
  /// Wraps [sink]; [onFailure] runs once per contained throw.
  GuardedTelemetry(this.sink, {required this.onFailure});

  /// The host's own sink - called as is when it behaves.
  final BridgeTelemetry sink;

  /// Runs once for every throw (or failed measure) the guard contained.
  final void Function() onFailure;

  void _failed() {
    try {
      onFailure();
    } catch (_) {}
  }

  @override
  void info(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {
    try {
      sink.info(message, category: category, context: context);
    } catch (_) {
      _failed();
    }
  }

  @override
  void warn(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {
    try {
      sink.warn(message, category: category, context: context);
    } catch (_) {
      _failed();
    }
  }

  @override
  void error(
    String message, {
    Object? error,
    StackTrace? stackTrace,
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {
    try {
      sink.error(
        message,
        error: error,
        stackTrace: stackTrace,
        category: category,
        context: context,
      );
    } catch (_) {
      _failed();
    }
  }

  @override
  Future<T> measure<T>(
    String label,
    Future<T> Function() body, {
    Map<String, Object?>? context,
  }) {
    Future<T>? ran;
    // الجسم مرة واحدة مهما نادى المصرف
    Future<T> once() => ran ??= body();
    final Future<T> viaSink;
    try {
      viaSink = sink.measure<T>(label, once, context: context);
    } catch (_) {
      _failed();
      return once();
    }
    return viaSink.then<T>(
      (value) => value,
      onError: (Object _) {
        final own = ran;
        if (own == null) {
          // المصرف فشل قبل أن ينادي الجسم: يُنفَّذ الجسم هنا
          _failed();
          return once();
        }
        // الجسم نُفّذ: نتيجته هي الحكم — خطؤه يُمرَّر كما هو، ونجاحه
        // يعني أن المصرف وحده فشل فيُعدّ
        return own.then<T>((value) {
          _failed();
          return value;
        });
      },
    );
  }
}
