// تلقيمة مهلة اكتمال الترويسات: باب القبول لكل نقلٍ لا يمرّ من بوابة
// مصافحة TLS - وحارس كل مقبس يُسلَّم إلى HttpServer على النقل الآمن
// يعيش داخل محوّله الآمن بعد بوابته فيبقى المسلَّم على شكله الأصلي.
// ملكية المقبس هي المقبض الوحيد للقطع: الطلبات الناقصة ترويساتها
// لا تُولّد HttpRequest أصلاً (توثيق dart:io حرفاً: «Incomplete requests,
// in which all or part of the header is missing, are ignored») ولا مهلة
// ترويسات في سطح HttpServer، فالقطع تحت HttpServer حيث المقبس في اليد
// حصراً. الساعة مسلَّحة عند ولادة الغلاف (القبول على الأبواب العادية،
// والتسليم على النقل الآمن الذي تغطيه مهلة المصافحة قبله)، ولا تُعاد
// بالبايتات، وتُلغى عند مُنهي الترويسات؛ وعلى اتصال مُبقى تُسلَّح عند أول
// بايت من الطلب التالي حصراً لا عند انتهاء الرد السابق - فالمُبقى الخامل
// لا ساعة عليه ويبقى تحت مهلة الخمول. والقطع هادئ: تدمير المقبس الداخلي
// يبلغ النظير على السلك بلا بايت ولا رد ولا رمز جديد. وتفريص الطلب
// التالي لا يحتاج إعادة بناء محلل: ماسح أسطر واحد بحالة ثابتة الحجم
// يحاكي محلل SDK الجاري (FramingDialect) في Content-Length
// وTransfer-Encoding وConnection، وما يرفضه dart:io لا يُسرَّح - اتجاه
// السلامة لا قطعٌ كاذب ولا تسريحٌ مجاني، والأجسام المعلنة بالعدد تُعدّ
// عدداً حصراً فلا بايت جسم يُمسّ ولا يُفحص نمطه
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data' show Uint8List;

/// The header-completion deadline feed: the plain acceptance door. It
/// wraps a bound [ServerSocket] and delivers every accepted socket wrapped
/// in a [HeaderDeadlineSocket] whose clock runs from the accept - a client
/// that stalls inside its request headers (silent or dripping alike) is
/// cut on the wire at the deadline and cannot hold the open socket past
/// it. `HttpServer.listenOn` consumes exactly [listen], [port],
/// [address], and [close] - the measured narrow surface, the same one the
/// TLS feed proves. Closing the feed stops the accept loop, stops every
/// live deadline clock (the connections themselves belong to the owning
/// server's close), and closes the delivered-socket stream; `HttpServer`
/// close never passes through here, so the owning server closes the feed
/// by its own hand in `stop` and in the orphan path.
class HeaderWatchdogFeed extends Stream<Socket> implements ServerSocket {
  /// Builds the feed over [door]. [deadline] is the header-completion
  /// deadline every delivered connection carries; [onCut], when given,
  /// runs once for every connection cut at that deadline (the owning
  /// server counts it).
  HeaderWatchdogFeed({
    required ServerSocket door,
    required Duration deadline,
    void Function()? onCut,
  }) : _door = door,
       _deadline = deadline,
       _onCut = onCut {
    _door.listen(_onAccepted, onError: (Object error) => _out.addError(error));
  }

  final ServerSocket _door;
  final Duration _deadline;
  final void Function()? _onCut;
  final StreamController<Socket> _out = StreamController<Socket>();
  final Set<HeaderDeadlineSocket> _live = <HeaderDeadlineSocket>{};
  bool _closed = false;

  // هل استُمع على دفق التسليم قط؟ listenOn لا تشترك إلا حين ينادي
  // المضيف listen على HttpServer، وفشلٌ بين الولادة والاستماع (مسار
  // يونكس مشغول مثلاً) يغلق التلقيمة بلا مستمع قط — وإغلاق متحكم
  // باشتراك واحد لم يُستمع قط لا يكتمل أبداً لأنه ينتظر مستهلكاً لن
  // يأتي، فالإغلاق ينتظر المنفذ حين وُجد وحده حين لم يوجد
  bool _hasListener = false;

  void _onAccepted(Socket socket) {
    if (_closed) {
      // قبول كان في الطريق عند الإغلاق: بلا مستمع بعد الإغلاق
      socket.destroy();
      return;
    }
    late final HeaderDeadlineSocket wrapped;
    wrapped = HeaderDeadlineSocket(
      socket,
      _deadline,
      onDead: () => _live.remove(wrapped),
      onCut: _onCut,
    );
    _live.add(wrapped);
    _out.add(wrapped);
  }

  @override
  Future<ServerSocket> close() async {
    _closed = true;
    // ساعات الأحياء تُوقف عند إغلاق التلقيمة: المقابس نفسها ملك إغلاق
    // الخادم، والقطع بعد الإغلاق لا معنى له
    for (final wrapped in _live.toList()) {
      wrapped.stopClock();
    }
    _live.clear();
    await _door.close();
    if (_hasListener) {
      await _out.close();
    } else {
      // بلا مستمع قط: الإغلاق يُعلَّم ولا يُنتظر — انتظارُه هنا كان
      // يعلّق البدء الفاشل كله إلى أبد (مقيس في حاوية لينكس)
      unawaited(_out.close());
    }
    return this;
  }

  @override
  StreamSubscription<Socket> listen(
    void Function(Socket event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    _hasListener = true;
    return _out.stream.listen(
      onData,
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }

  @override
  int get port => _door.port;

  @override
  InternetAddress get address => _door.address;
}

/// The generation of the dart:io HTTP request parser this process runs -
/// the scanner mirrors its framing decisions per generation, because the
/// three generations the package's SDK range spans read the same bytes
/// differently:
/// * [exactValue] (Dart 3.8-3.11): a `Transfer-Encoding` line is chunked
///   only when its whole value is `chunked` (case-insensitive), the flag
///   never resets on a later line, a non-chunked request is not refused,
///   and a `Content-Length` after the first `Transfer-Encoding` is not
///   added to the headers (http_parser.dart 3.8.0:706-770, the TE branch :738-744).
/// * [anyToken] (Dart 3.12): as above, but any comma-separated token equal
///   to `chunked` sets the flag (3.12.0:749-761).
/// * [lastToken] (Dart 3.13 and later): the last token of the last
///   non-empty `Transfer-Encoding` line decides, and a request whose
///   final coding is not `chunked` is refused and closed (3.13.0:405-414,
///   781-790).
// جيل محلل dart:io: الفاحص يحاكي قرارات التأطير لكل جيل، لأن الأجيال
// الثلاثة في مدى SDK الحزمة تقرأ البايتات نفسها قراءات مختلفة
enum FramingDialect {
  /// Dart 3.8-3.11.
  exactValue,

  /// Dart 3.12.
  anyToken,

  /// Dart 3.13 and later.
  lastToken,
}

/// The [FramingDialect] for a `Platform.version` string; anything it
/// cannot read is taken as the newest generation.
FramingDialect framingDialectFor(String platformVersion) {
  final m = RegExp(r'^(\d+)\.(\d+)').firstMatch(platformVersion);
  if (m == null) return FramingDialect.lastToken;
  final major = int.parse(m.group(1)!);
  final minor = int.parse(m.group(2)!);
  if (major < 3) return FramingDialect.exactValue;
  if (major > 3) return FramingDialect.lastToken;
  if (minor <= 11) return FramingDialect.exactValue;
  if (minor == 12) return FramingDialect.anyToken;
  return FramingDialect.lastToken;
}

/// The dialect of the running SDK, read once.
final FramingDialect hostFramingDialect = framingDialectFor(Platform.version);

/// The clock and the request-header scanner for one connection - one
/// class shared by both transports: the plain wrapper
/// (HeaderDeadlineSocket) and the TLS adapter, which hosts it inside the
/// delivered `SecureSocket` itself. The clock arms at
/// construction (accept on the plain transports, delivery on TLS whose
/// handshake window covers the path before it), is never restarted by
/// arriving bytes, is dropped at the header terminator, and on a
/// kept-alive connection arms again at the first byte of the next
/// request only - a connection that sends nothing after its reply
/// carries no clock and stays under the idle timeout. At the deadline
/// the cut is quiet through [onCut]: the owner destroys its socket and
/// closes its delivered stream - no bytes, no reply, no new wire code.
/// The scanner frames each request the way the running SDK's own parser
/// does ([FramingDialect]): lines end at LF (a superset of CRLF, so every
/// header block the server's parser terminates, this scan terminates
/// too); `Content-Length`, `Transfer-Encoding` and `Connection` are
/// matched by name byte by byte and their values digested in fixed-size
/// state - leading and trailing spaces dropped, an obs-fold continuing the
/// value with one space, tokens split by the generation's own tokenizer -
/// so a long padded line is framed exactly, never dropped, and no line
/// buffer exists to cap. A value dart:io refuses (it closes the
/// connection itself) leaves the clock where it is: nothing the scan
/// cannot frame is retired. Bodies are never scanned for shape: a
/// declared length is counted byte-wise, and a chunked body is tracked by
/// the chunked grammar to its cycle end.
// الساعة ومُفرِّص الترويسات معاً لاتصال واحد — صنفٌ واحد يُستعمل في
// المسارين: الغلاف العادي (HeaderDeadlineSocket) والمحوّل الآمن
// (_RawSecureAdapter) الذي يحتضنه داخل المقبس المسلَّم نفسه. الساعة
// تُسلَّح عند الولادة (القبول عادياً، والتسليم آمناً حيث تغطي مهلة
// المصافحة ما قبلها)، ولا تُعاد بالبايتات، وتُنزع عند مُنهي الترويسات،
// وعلى الاتصال المُبقى تُسلَّح عند أول بايت من الطلب التالي حصراً —
// اتصالٌ لا يرسل شيئاً بعد ردّه بلا ساعة ويبقى تحت مهلة الخمول. عند
// الموعد القطع هادئاً عبر نداء onCut: المالك يدمّر مقبسه ويغلق دفق
// تسليمه — لا بايت ولا رد ولا رمز جديد. والمُفرِّص يؤطّر كل طلب كما
// يؤطّره محلل SDK الجاري نفسه (FramingDialect): الأسطر تنتهي بـ LF،
// والأسماء الثلاثة تُطابق بايتاً بايتاً، وقيمها تُهضم بحالة ثابتة الحجم
// بلا مخزن (طرح البادئ والختامي، والطيّ مسافة، والتقطيع بمجزئ الجيل)،
// فالسطر الطويل المبطّن يُؤطَّر بدقة ولا يُسقط. والقيمة التي يرفضها
// dart:io (فيغلق الاتصال بنفسه) لا تُسرّح شيئاً. الأجسام لا تُفحص شكلاً:
// المعلن يُعدّ بايتاً بايتاً، والمقطّع يُتتبع بقواعد نهاية دورته حصراً.
class HeaderTracker {
  HeaderTracker({
    required Duration deadline,
    required void Function() onCut,
    FramingDialect? dialect,
  }) : _deadline = deadline,
       _onCut = onCut,
       _dialect = dialect ?? hostFramingDialect {
    // الساعة من لحظة الولادة (القبول عادياً، والتسليم آمناً)
    _arm();
  }

  final Duration _deadline;
  final void Function() _onCut;
  final FramingDialect _dialect;
  Timer? _timer;
  bool _dead = false;
  bool _armed = false;
  int _deadlineAtUs = 0;

  // انتظار أول بايت من الطلب التالي على اتصال مُبقى: لا ساعة قبله
  bool _awaitingFirstByte = false;

  // ── مُفرِّص الترويسات: أسطر الطلب، وعدّ الجسم المعلن، والتسريح ──
  static const int _maxLineBytes = 16384;
  static const int _phaseHeaders = 0;
  static const int _phaseBody = 1;
  static const int _phaseRetired = 2;
  static const int _phaseChunked = 3;

  int _phase = _phaseHeaders;
  int? _contentLength;
  bool _chunked = false;
  int _bodyLeft = 0;
  // حقائق التأطير المرآة من محلل dart:io: هل Connection يحمل الرمز
  // upgrade (هو وحده معيار الترقية عنده)، وهل مُرّت ترويسة
  // Transfer-Encoding، وهل جاء Content-Length قبل أول Transfer-Encoding
  // (الجيلان الأقدمان لا يضيفان العدد الآتي بعده)
  bool _connUpgrade = false;
  bool _te = false;
  // قواعد الجسم المقطّع كما يقرؤها dart:io: حجم ست عشري (قد يكون
  // فارغاً فيُقرأ صفراً) ثم امتداد بعد فاصلة منقوطة ثم [CR]LF ثم
  // البيانات ثم [CR]LF، إلى قطعة الصفر، ثم CR* LF فنهاية الدورة - بلا
  // ترويسات ختامية
  int _ck = _ckSizeDigits;
  int _ckSize = 0;
  int _ckLeft = 0;
  static const int _ckSizeDigits = 0;
  static const int _ckExtension = 1;
  static const int _ckData = 2;
  static const int _ckAfterData = 3;
  static const int _ckAfterZero = 4;
  static const int _ckSizeLf = 5;
  static const int _ckAfterDataLf = 6;
  // ── الساعة ──

  // المؤقت كسول واحد لكل اتصال: التسليح يخزّن موعداً مطلقاً وينشئ
  // المؤقت إن لم يوجد، ومُنهي الترويسات ينزع العلم دون إلغاء (فلا
  // إنشاء وإلغاء لكل طلب على اتصال مُبقى)، وعند انطلاق المؤقت يعيد
  // الجدولة إن بقي من الموعد، فلا قطع مبكر
  static final Stopwatch _mono = Stopwatch()..start();

  void _arm() {
    if (_dead || _armed) return;
    _armed = true;
    _deadlineAtUs = _mono.elapsedMicroseconds + _deadline.inMicroseconds;
    _timer ??= Timer(_deadline, _onTimer);
  }

  // نزع العلم دون إلغاء المؤقت: مُنهي الترويسات وحده يستعمله — المؤقت
  // يبقى معلقاً للاتصال يعاد جدولته عند التسليح التالي
  void _disarm() {
    _armed = false;
  }

  void _onTimer() {
    _timer = null;
    if (_dead || !_armed) return;
    final left = _deadlineAtUs - _mono.elapsedMicroseconds;
    if (left > 0) {
      _timer = Timer(Duration(microseconds: left), _onTimer);
      return;
    }
    _cut();
  }

  /// Stops the deadline clock without touching the connection - the feed's
  /// close and the consumer's departure use it; the socket itself belongs
  /// to the owning server's close.
  void stopClock() {
    _armed = false;
    _timer?.cancel();
    _timer = null;
  }

  void _cut() {
    _timer = null;
    _armed = false;
    _markDead();
    // القطع الهادئ: المالك يدمّر مقبسه الداخلي فيبلغ النظير على السلك
    // - لا بايت ولا رد ولا رمز جديد، والإغلاق نفسه هو التقرير
    _onCut();
  }

  void _markDead() {
    if (_dead) return;
    _dead = true;
  }

  void track(Uint8List chunk) {
    if (_dead) return;
    _track(chunk);
  }

  // انصراف المستهلك أو موت الاتصال من مالكه: الساعة توقف ولا قطع على
  // مقبس مُهجور
  void retire() {
    _markDead();
    stopClock();
  }

  // ── التفريص ──

  // فاحص مقطعي بحالة ثابتة الحجم: السطر يُتتبع بطوله وأول بايت فيه،
  // واسم الترويسة يُطابَق بايتاً بايتاً على الأسماء الثلاثة المتتبعة
  // (Content-Length وTransfer-Encoding وConnection) ثم تُهضم قيمتها
  // بآلة حالات بلا مخزن — فلا سقف يُتجاوز ولا سطر طويل مبطّن بمسافات
  // يُسقط من الحساب، ولا يُنسخ بايت. والقيمة تُقرأ كما يقرؤها
  // محلل dart:io نفسه: المسافات البادئة تُطرح، والطيّ (سطر يبدأ بمسافة
  // أو جدولة) يُلحق بالقيمة السابقة مسافةً واحدة، والمسافات
  // الختامية تُطرح، ثم تُقطّع إلى رموز بمجزئ إصدار dart:io الجاري
  // ([FramingDialect]).
  int _lineLen = 0;
  int _lineFirst = -1;

  // نوع السطر الجاري: غير متتبع، أو اسمٌ قيد المطابقة، أو قيمة أحد
  // الثلاثة
  static const int _kNone = 0;
  static const int _kName = 1;
  static const int _kCl = 2;
  static const int _kTe = 3;
  static const int _kCo = 4;
  int _kind = _kNone;
  int _nameLen = 0;
  int _nameMask = 0;
  // قيمة متتبعة انتهى سطرها ولم يُحسم بعدُ هل يليها طيّ: تُحسم عند أول
  // بايت من السطر التالي، أو عند السطر الفارغ
  int _pendKind = _kNone;
  // أول بايت من سطر الطيّ هو علامة الطيّ نفسها لا جزء من القيمة
  bool _foldMark = false;

  /// Bytes the scanner reserves per connection for header-line text. The
  /// scanner keeps no line buffer at all: names are matched and values
  /// digested byte by byte in fixed-size state, so this is always 0. For
  /// tests only (the deterministic memory witness reads it); the class is
  /// not exported, so the package's public surface stays unchanged.
  // القارئ للاختبار حصراً: لا مخزن سطر أصلاً، فالمحجوز صفر مهما طال
  // السطر أو تجزّأ وصوله
  int get candidateReservedBytes => 0;

  /// For tests only: whether the scanner sits between requests - the
  /// last request's framing ended and no byte of the next one arrived, so
  /// no clock runs. The differential witness compares it with what the
  /// SDK's own parser served.
  // للاختبار حصراً: الفاحص بين طلبين — تأطير الطلب السابق انتهى ولا
  // ساعة قبل أول بايت من التالي
  bool get betweenRequests => _phase == _phaseHeaders && _awaitingFirstByte;

  /// For tests only: whether the header clock is armed right now.
  bool get clockArmed => _armed;

  /// For tests only: whether the scanner retired after an upgrade.
  bool get retired => _phase == _phaseRetired;

  void _lineReset() {
    _lineLen = 0;
    _lineFirst = -1;
    _kind = _kNone;
    _foldMark = false;
  }

  // السطر الفارغ: لا بايتات، أو بايت CR وحده (CRLF مُجرد طرفه)
  bool get _lineEmpty => _lineLen == 0 || (_lineLen == 1 && _lineFirst == 0x0D);

  // أول بايت من سطر غير فارغ في طور الترويسات: طيٌّ لقيمة متتبعة
  // معلّقة، أو حسمها ثم بداية سطر جديد
  void _lineBegin(int b) {
    _lineFirst = b;
    if (_pendKind != _kNone) {
      if (b == 0x20 || b == 0x09) {
        // obs-fold: dart:io يستبدل الطيّ بمسافة واحدة ثم يطرح المسافات
        // البادئة للسطر التالي، والقيمة نفسها تستمر
        _kind = _pendKind;
        _pendKind = _kNone;
        _foldMark = true;
        _valueFold();
        return;
      }
      _finalizePending();
    }
    final l = b | 0x20;
    if (l == 0x63 || l == 0x74) {
      _kind = _kName;
      _nameLen = 0;
      _nameMask = 0x7;
    } else {
      _kind = _kNone;
    }
  }

  // بايتات [from, to) من سطر متتبع (اسمٌ قيد المطابقة أو قيمة)
  void _lineBytes(Uint8List chunk, int from, int to) {
    for (var k = from; k < to; k++) {
      final b = chunk[k];
      if (_kind == _kName) {
        _nameByte(b);
        if (_kind == _kNone) return;
        continue;
      }
      if (_vCr) {
        // CR في وسط السطر: dart:io يرمي ("Failed to parse HTTP") فيغلق
        _vBad = true;
        _vCr = false;
      }
      if (b == 0x0D) {
        _vCr = true;
        continue;
      }
      if (_vStart) {
        if (b == 0x20 || b == 0x09) continue;
        _vStart = false;
      }
      _valueByte(b);
    }
  }

  void _nameByte(int b) {
    if (b == 0x3A) {
      final p = _nameLen;
      if ((_nameMask & 0x1) != 0 && p == _nCl.length) {
        _kind = _kCl;
      } else if ((_nameMask & 0x2) != 0 && p == _nTe.length) {
        _kind = _kTe;
      } else if ((_nameMask & 0x4) != 0 && p == _nCo.length) {
        _kind = _kCo;
      } else {
        _kind = _kNone;
        return;
      }
      _valueReset();
      return;
    }
    final l = (b >= 0x41 && b <= 0x5A) ? b + 0x20 : b;
    final p = _nameLen++;
    var mask = _nameMask;
    if ((mask & 0x1) != 0 && (p >= _nCl.length || _nCl[p] != l)) mask &= ~0x1;
    if ((mask & 0x2) != 0 && (p >= _nTe.length || _nTe[p] != l)) mask &= ~0x2;
    if ((mask & 0x4) != 0 && (p >= _nCo.length || _nCo[p] != l)) mask &= ~0x4;
    _nameMask = mask;
    if (mask == 0) _kind = _kNone;
  }

  // نهاية سطر غير فارغ: القيمة المتتبعة تُعلّق حتى يُعرف هل يليها طيّ
  void _lineEnd() {
    if (_kind >= _kCl) {
      _vCr = false;
      _pendKind = _kind;
    }
  }

  void _track(Uint8List chunk) {
    var i = 0;
    final n = chunk.length;
    while (i < n) {
      if (_awaitingFirstByte) {
        _awaitingFirstByte = false;
        _arm();
      }
      switch (_phase) {
        case _phaseHeaders:
          // بحث LF بالمقطع لا بايتاً بايتاً: [i, j) امتداد السطر الجاري
          var j = i;
          while (j < n && chunk[j] != 0x0A) {
            j++;
          }
          if (j > i) {
            var from = i;
            if (_lineLen == 0) {
              _lineBegin(chunk[i]);
              if (_foldMark) {
                _foldMark = false;
                from++;
              }
            }
            if (_kind != _kNone) _lineBytes(chunk, from, j);
            _lineLen += j - i;
            if (_lineLen > (1 << 30)) _lineLen = 1 << 30;
          }
          if (j == n) {
            i = n;
            break;
          }
          i = j + 1; // الـLF
          if (_lineEmpty) {
            _finalizePending();
            _lineReset();
            _headersComplete();
          } else {
            _lineEnd();
            _lineReset();
          }
        case _phaseBody:
          final take = (n - i) < _bodyLeft ? (n - i) : _bodyLeft;
          _bodyLeft -= take;
          i += take;
          if (_bodyLeft == 0) {
            _cycleEnded();
          }
        case _phaseChunked:
          i = _trackChunked(chunk, i, n);
        case _phaseRetired:
          // مسلَّح تسريحه (ترقية dart:io وحدها تُسرّح الآن): السكان
          // للمُنهي وحده، والسطر يُتتبع بالطول لا بالقائمة
          var j = i;
          while (j < n && chunk[j] != 0x0A) {
            j++;
          }
          final room = _maxLineBytes - _lineLen;
          if (j > i && j - i > room) {
            _lineReset();
            _disarm();
            i = i + room + 1;
          } else {
            if (j > i) {
              if (_lineLen == 0) _lineFirst = chunk[i];
              _lineLen += j - i;
            }
            if (j == n) {
              i = n;
              break;
            }
            i = j + 1;
            final empty = _lineEmpty;
            _lineReset();
            if (empty) {
              _disarm();
            }
          }
      }
      if (_phase == _phaseRetired && !_armed) {
        // ساعة الطلب الجاري حُسمت بعد التسريح: لا شيء يُفحص بعدُ
        return;
      }
    }
  }

  // قواعد الجسم المقطّع كما يقرؤها dart:io حالةً بحالة (http_parser:
  // CHUNK_SIZE وCHUNK_SIZE_EXTENSION وCHUNK_SIZE_ENDING وCHUNK_SIZE_
  // STARTING_CR/STARTING وCHUNKED_BODY_DONE_CR/DONE): حجم ست عشري لا
  // يتجاوز 0x7FFFFFFF، وسطر حجم فارغ يُقرأ صفراً، وCR لا يليه إلا LF،
  // وبعد قطعة الصفر CR* ثم LF وحده - لا ترويسات ختامية. وبايت خارج القواعد
  // يجعل dart:io يفشل الطلب ويغلق الاتصال، فيعود الفاحص إلى طور
  // الترويسات مغلقاً - ولا تسريح
  int _trackChunked(Uint8List chunk, int i, int n) {
    while (i < n && _phase == _phaseChunked) {
      final b = chunk[i];
      switch (_ck) {
        case _ckSizeDigits:
          i++;
          final h = b | 0x20;
          if (b >= 0x30 && b <= 0x39) {
            _ckSize = _ckSize * 16 + (b - 0x30);
          } else if (h >= 0x61 && h <= 0x66) {
            _ckSize = _ckSize * 16 + (h - 0x61 + 10);
          } else if (b == 0x3B) {
            _ck = _ckExtension;
          } else if (b == 0x0D) {
            _ck = _ckSizeLf;
          } else if (b == 0x0A) {
            _ckEndSize();
          } else {
            _cycleEnded();
          }
          if (_ckSize > 0x7FFFFFFF) _cycleEnded();
        case _ckExtension:
          i++;
          if (b == 0x0D) {
            _ck = _ckSizeLf;
          } else if (b == 0x0A) {
            _ckEndSize();
          }
        case _ckSizeLf:
          i++;
          if (b == 0x0A) {
            _ckEndSize();
          } else {
            _cycleEnded();
          }
        case _ckData:
          final take = (n - i) < _ckLeft ? (n - i) : _ckLeft;
          _ckLeft -= take;
          i += take;
          if (_ckLeft == 0) _ck = _ckAfterData;
        case _ckAfterData:
        case _ckAfterDataLf:
          i++;
          if (b == 0x0A) {
            _ck = _ckSizeDigits;
            _ckSize = 0;
          } else if (b == 0x0D && _ck == _ckAfterData) {
            _ck = _ckAfterDataLf;
          } else {
            _cycleEnded();
          }
        case _ckAfterZero:
          i++;
          // CHUNKED_BODY_DONE_CR يقبل CR مكرراً قبل LF؛ وLF نهاية الطلب،
          // وغيرهما خطأ يغلق به dart:io الاتصال - كلاهما ينهي الدورة
          if (b != 0x0D) _cycleEnded();
      }
    }
    return i;
  }

  void _ckEndSize() {
    if (_ckSize == 0) {
      _ck = _ckAfterZero;
    } else {
      _ck = _ckData;
      _ckLeft = _ckSize;
    }
  }

  // ── هضم القيمة: حالة ثابتة الحجم بلا مخزن ──
  //
  // القيمة المنطقية كما يبنيها dart:io: بايتات السطر بعد طرح المسافات
  // والجدولات البادئة، وكل طيّ مسافةٌ واحدة يليها طرحٌ جديد للبادئ،
  // ثم تُطرح المسافات والجدولات الختامية. ولأن الختامية لا تُعرف إلا
  // عند النهاية، تُؤجَّل كل مسافة/جدولة في عدّاد ولا تُلتزم إلا حين
  // يليها بايت آخر — فما بقي معلّقاً عند النهاية هو الختامي المطروح.
  //
  // المطابقة على كلمة واحدة من سبعة أحرف (chunked لـ Transfer-Encoding
  // وupgrade لـ Connection) بسجلّات إزاحة: آخر سبعة بايتات ملتزمة
  // (_vRaw)، وآخر ثمانية بايتات ليست بيضاء في معيار trim لدى Dart
  // (_vNw) مع مواضعها (_vNwPos)، وهذا يكفي لكل مجزئ بلا نسخ.
  bool _vStart = false; // طرح المسافات البادئة جارٍ
  bool _vCr = false; // CR رُئي وينتظر LF
  bool _vBad = false; // CR في وسط السطر: dart:io يرفض الطلب
  int _vWs = 0; // مسافات/جدولات مؤجلة لم تُلتزم
  // Content-Length
  int _clValue = 0;
  int _clSig = 0;
  bool _clDigit = false;
  bool _clWsAfter = false;
  bool _clBad = false;
  bool _clDup = false;
  // الرمز/المقطع الجاري (لكل مجزئ)
  int _vLen = 0; // البايتات الملتزمة في الرمز الجاري (أو القيمة كلها)
  int _vSp = 0; // مسافاته وجدولاته الملتزمة (المجزئ القديم)
  int _vRaw = 0; // آخر سبعة بايتات ملتزمة، مُصغّرة
  int _vNw = 0; // آخر ثمانية بايتات ليست بيضاء، مُصغّرة
  int _vNwCount = 0;
  final List<int> _vNwPos = List<int>.filled(8, 0);
  bool _vNwGap = false; // بياضٌ بين بايتين غير أبيضين في الرمز
  bool _vNwWsAfter = false;
  // حالة مجزئ الإصدارات 3.13 فما بعد: 0 بداية القيمة، 1 داخل رمز،
  // 2 بعد فاصلة يطرح المسافات
  int _vTokState = 0;
  bool _vAny = false; // رمزٌ ما طابق الكلمة
  bool _vLast = false; // آخر رمز طابق الكلمة (3.13+)
  bool _vNonEmpty = false; // للقيمة رمزٌ واحد على الأقل (3.13+)

  static const int _wChunked = 0x6368756e6b6564; // "chunked"
  static const int _wUpgrade = 0x75706772616465; // "upgrade"
  static const int _mask56 = 0xFFFFFFFFFFFFFF;

  void _valueReset() {
    _vStart = true;
    _vCr = false;
    _vBad = false;
    _vWs = 0;
    _clValue = 0;
    _clSig = 0;
    _clDigit = false;
    _clWsAfter = false;
    _clBad = false;
    _vTokState = 0;
    _vAny = false;
    _vLast = false;
    _vNonEmpty = false;
    _tokenReset();
  }

  void _tokenReset() {
    _vLen = 0;
    _vSp = 0;
    _vRaw = 0;
    _vNw = 0;
    _vNwCount = 0;
    _vNwGap = false;
    _vNwWsAfter = false;
  }

  void _valueFold() {
    _valueByte(0x20);
    _vStart = true;
  }

  // بياضُ trim لدى Dart في نطاق البايت: 9-13 و32 و0x85 و0xA0
  static bool _dartSpace(int b) =>
      b == 0x20 || (b >= 0x09 && b <= 0x0D) || b == 0x85 || b == 0xA0;

  // التزام بايت في الرمز الجاري
  void _commit(int b) {
    final l = (b >= 0x41 && b <= 0x5A) ? b + 0x20 : b;
    final pos = _vLen++;
    if (b == 0x20 || b == 0x09) _vSp++;
    _vRaw = ((_vRaw << 8) | l) & _mask56;
    if (_dartSpace(b)) {
      if (_vNwCount > 0) _vNwWsAfter = true;
    } else {
      if (_vNwWsAfter) _vNwGap = true;
      _vNwWsAfter = false;
      _vNw = (_vNw << 8) | l;
      _vNwPos[_vNwCount & 7] = pos;
      _vNwCount++;
    }
  }

  // التزام المسافات المؤجلة: العدّادات بكاملها، والسجلات بما يكفي
  void _commitWs() {
    final w = _vWs;
    if (w == 0) return;
    _vWs = 0;
    if (w <= 8) {
      for (var k = 0; k < w; k++) {
        _commit(0x20);
      }
      return;
    }
    _vLen += w - 8;
    _vSp += w - 8;
    for (var k = 0; k < 8; k++) {
      _commit(0x20);
    }
  }

  void _valueByte(int b) {
    switch (_kind) {
      case _kCl:
        _clByte(b);
      case _kTe:
      case _kCo:
        switch (_mode) {
          case _mWhole:
            if (b == 0x20 || b == 0x09) {
              _vWs++;
            } else {
              _commitWs();
              _commit(b);
            }
          case _mOldTokens:
            if (b == 0x20 || b == 0x09) {
              _vWs++;
            } else if (b == 0x2C) {
              _commitWs();
              _oldTokenEnd();
              _tokenReset();
            } else {
              _commitWs();
              _commit(b);
            }
          default:
            _newTokenByte(b);
        }
    }
  }

  // Content-Length: أرقام فحسب بعد الطرح، والمسافة بين رقمين تُفسده
  void _clByte(int b) {
    if (b >= 0x30 && b <= 0x39) {
      if (_clWsAfter) {
        _clBad = true;
        return;
      }
      final d = b - 0x30;
      if (_clSig > 0 || d != 0) _clSig++;
      if (_clSig <= 18) _clValue = _clValue * 10 + d;
      _clDigit = true;
    } else if (b == 0x20 || b == 0x09) {
      // مسافة قبل أي رقم لا تأتي إلا من طيّ (" 5"): يرفضها dart:io
      if (_clDigit) {
        _clWsAfter = true;
      } else {
        _clBad = true;
      }
    } else {
      _clBad = true;
    }
  }

  // أوضاع المجزئ: القيمة كاملة (Transfer-Encoding على 3.8-3.11)، أو
  // المجزئ القديم (3.8-3.12)، أو المجزئ الجديد (3.13+)
  static const int _mWhole = 0;
  static const int _mOldTokens = 1;
  static const int _mNewTokens = 2;

  int get _mode {
    if (_dialect == FramingDialect.lastToken) return _mNewTokens;
    if (_kind == _kTe && _dialect == FramingDialect.exactValue) {
      return _mWhole;
    }
    return _mOldTokens;
  }

  // مقطع المجزئ القديم بين فاصلتين: رمزه r[k..m) حيث k عدد مسافاته
  // وجدولاته كلها (المجزئ يزيح بدايته مع كل مسافة)، فـ Connection
  // يطابق upgrade حرفاً بلا قصّ، وTransfer-Encoding (3.12) يطابق
  // chunked بعد trim
  void _oldTokenEnd() {
    final k = _vSp;
    final m = _vLen;
    if (_kind == _kCo) {
      if (m - k == 7 && _vRaw == _wUpgrade) _vAny = true;
      return;
    }
    if (_nwExactly7From(k)) _vAny = true;
  }

  // هل البايتات غير البيضاء في المواضع >= from سبعةٌ متجاورة تكتب
  // chunked؟
  bool _nwExactly7From(int from) {
    final c = _vNwCount;
    if (c < 7) return false;
    final first = _vNwPos[(c - 7) & 7];
    final last = _vNwPos[(c - 1) & 7];
    if (first < from) return false;
    if (c > 7 && _vNwPos[(c - 8) & 7] >= from) return false;
    if (last - first != 6) return false;
    return (_vNw & _mask56) == _wChunked;
  }

  // المجزئ الجديد (3.13+): الرمز يبدأ بأول بايت غير مسافة بعد الفاصلة
  // - وأول بايت يدخله بلا شرط ولو كان فاصلة - ويمتد إلى الفاصلة التالية،
  // وتُقصّ مسافاته الختامية. وفي بداية القيمة لا طرح (القيمة مقصوصة
  // عنده)، فمسافة الطيّ البادئة تدخل الرمز
  void _newTokenByte(int b) {
    final ws = b == 0x20 || b == 0x09;
    switch (_vTokState) {
      case 0:
        if (ws) {
          _vWs++;
          return;
        }
        _vTokState = 1;
        _commitWs();
        _commit(b);
      case 2:
        if (ws) return;
        _vTokState = 1;
        _tokenReset();
        _commit(b);
      default:
        if (b == 0x2C) {
          _vWs = 0;
          _newTokenEnd();
          _vTokState = 2;
        } else if (ws) {
          _vWs++;
        } else {
          _commitWs();
          _commit(b);
        }
    }
  }

  void _newTokenEnd() {
    _vNonEmpty = true;
    if (_kind == _kCo) {
      if (_vLen == 7 && _vRaw == _wUpgrade) _vAny = true;
      return;
    }
    _vLast = _vNwCount == 7 && !_vNwGap && (_vNw & _mask56) == _wChunked;
  }

  // حسم القيمة المعلّقة: آخر ما يُطابق محلل dart:io عند انتهاء ترويسة
  // (http_parser.dart: 3.8.0:706-770 · 3.12.0:717-790 · 3.13.0:
  // 749-819 · 3.14.1 مثله)
  void _finalizePending() {
    final kind = _pendKind;
    _pendKind = _kNone;
    if (kind == _kNone || _vBad) return;
    final saved = _kind;
    _kind = kind;
    switch (kind) {
      case _kCl:
        _noteContentLength();
      case _kTe:
        _te = true;
        switch (_mode) {
          case _mWhole:
            // 3.8-3.11: القيمة كاملة تُقارن بـ chunked، والعلم لا يُعاد
            // أبداً (سطر لاحق لا يمحوه)
            _vWs = 0;
            if (_vLen == 7 && _vRaw == _wChunked) _chunked = true;
          case _mOldTokens:
            // 3.12: أي رمز chunked يكفي، والعلم لا يُعاد
            _vWs = 0;
            _oldTokenEnd();
            if (_vAny) _chunked = true;
          default:
            // 3.13+: آخر رمز في آخر سطر له رموز، وقيمة فارغة لا تغيّر
            if (_vTokState == 1) {
              _vWs = 0;
              _newTokenEnd();
            }
            if (_vNonEmpty) _chunked = _vLast;
        }
      case _kCo:
        if (_mode == _mOldTokens) {
          _vWs = 0;
          _oldTokenEnd();
        } else if (_vTokState == 1) {
          _vWs = 0;
          _newTokenEnd();
        }
        if (_vAny) _connUpgrade = true;
    }
    _kind = saved;
  }

  // Content-Length صالح عند dart:io: غير فارغ، أرقام فحسب، وعلى 3.13+
  // أقل من 16 رقماً معنوياً ("Content-Length too large")، وعلى ما قبلها
  // ما يتسع له int.parse (حدّنا 18 رقماً معنوياً، وما فوقه لا يُخدم
  // أصلاً تحت سقوف الجسم). وفي الجيلين الأقدمين العدد الآتي بعد
  // Transfer-Encoding لا يُضاف إلى الترويسات فلا يؤطّر شيئاً
  void _noteContentLength() {
    if (!_clDigit || _clBad) return;
    final limit = _dialect == FramingDialect.lastToken ? 15 : 18;
    if (_clSig > limit) return;
    if (_te && _dialect != FramingDialect.lastToken) return;
    final value = _clValue;
    // Content-Length ثانٍ - مساوٍ أو مخالف - يرفض به dart:io الطلب ويغلق
    // (مُشاهَد على 3.8 و3.12 و3.14): لا تأطير، والدورة تنتهي
    if (_contentLength != null) {
      _clDup = true;
      return;
    }
    _contentLength = value;
  }

  static const List<int> _nCl = [
    99,
    111,
    110,
    116,
    101,
    110,
    116,
    45,
    108,
    101,
    110,
    103,
    116,
    104,
  ];
  static const List<int> _nTe = [
    116,
    114,
    97,
    110,
    115,
    102,
    101,
    114,
    45,
    101,
    110,
    99,
    111,
    100,
    105,
    110,
    103,
  ];
  static const List<int> _nCo = [
    99,
    111,
    110,
    110,
    101,
    99,
    116,
    105,
    111,
    110,
  ];

  void _headersComplete() {
    // مُنهي الترويسات: ساعة القبول تنتهي هنا بنزع العلم دون إلغاء،
    // وطور الجسم له حده القائم
    _disarm();
    if (_clDup) {
      _cycleEnded();
      return;
    }
    if (_connUpgrade) {
      // ترقية dart:io وحدها تُسرّح: Connection يحمل الرمز upgrade
      // (http_parser.dart: 3.8.0:751-759 · 3.13.0:795-808 · main:
      // :796-809، الإسناد في نهاية الحلقة) — عندها يُفصل المقبس إلى
      // القناة بمهلاتها أو يُدمَّر بعد الرد، فلا اتصال HTTP يعاد
      // استعماله ليظل بلا حاكم
      _phase = _phaseRetired;
      _awaitingFirstByte = false;
      return;
    }
    if (_chunked) {
      // الجسم المقطّع يُتتبع بقواعده إلى نهاية الدورة فلا تسريح
      _phase = _phaseChunked;
      _ck = _ckSizeDigits;
      _ckSize = 0;
      return;
    }
    if (_te && _dialect == FramingDialect.lastToken) {
      // 3.13+: TE لا ينتهي بـ chunked في طلب يرميه dart:io ويغلق
      // (http_parser.dart 3.13.0:405-414) — البقاء مغلقاً لا تسريح
      _cycleEnded();
      return;
    }
    // ما قبل 3.13: TE غير chunked لا يُرفض، والطلب يُؤطَّر بـ
    // Content-Length إن سبق أول TE وإلا فبلا جسم
    final length = _contentLength ?? 0;
    if (length > 0) {
      _bodyLeft = length;
      _phase = _phaseBody;
      return;
    }
    _cycleEnded();
  }

  void _cycleEnded() {
    _phase = _phaseHeaders;
    _contentLength = null;
    _clDup = false;
    _chunked = false;
    _bodyLeft = 0;
    _connUpgrade = false;
    _te = false;
    _pendKind = _kNone;
    _awaitingFirstByte = true;
  }
}

/// The plain-transport wrapper: everything passes through to the wrapped
/// socket untouched (reads, writes, options, the closing contract), and
/// one thing is added - the request headers' completion deadline, carried
/// by the shared [HeaderTracker]. The cut is quiet through the tracker's
/// onCut: this wrapper destroys the inner socket and closes its delivered
/// stream - no bytes, no reply, no new wire code. The TLS transport
/// carries the same tracker inside its adapter instead of a wrapper, so
/// the delivered object stays a `SecureSocket`.
// غلاف `Socket` على الأبواب العادية: كل شيء يمرّ للمقبس الداخلي كما هو
// (القراءة والكتابة وعقد الإغلاق)، والحارس وحده المضاف — ساعة ومُفرِّص
// من `HeaderTracker` الصنف المشترك الذي يحتضنه محوّل TLS داخله. القطع:
// المالك يدمّر المقبس الداخلي ويغلق دفق تسليمه، فيبلغ النظير على السلك
// بلا بايت ولا رد ولا رمز جديد.
class HeaderDeadlineSocket implements Socket {
  HeaderDeadlineSocket(
    this._inner,
    this._deadline, {
    void Function()? onDead,
    void Function()? onCut,
  }) : _onDead = onDead,
       _onCutReport = onCut {
    _out = StreamController<Uint8List>(
      sync: true,
      onPause: () => _sub.pause(),
      onResume: () => _sub.resume(),
      onCancel: () {
        // المستهلك انصرف: الساعة تُوقف معه لا قطعٌ على مقبس مُهجور
        _scanner.retire();
        return _sub.cancel();
      },
    );
    _scanner = HeaderTracker(
      deadline: _deadline,
      onCut: () {
        // القطع الهادئ: تدمير المقبس الداخلي يبلغ النظير على السلك - لا
        // بايت ولا رد ولا رمز جديد، والإغلاق نفسه هو التقرير
        _inner.destroy();
        if (!_out.isClosed) _out.close();
        _markDead();
        // العدّ للمالك: القطع صامت على السلك لا في العدّادات
        _onCutReport?.call();
      },
    );
    _sub = _inner.listen(
      _onInnerData,
      onError: (Object _) => _onInnerGone(),
      onDone: _onInnerGone,
    );
  }

  final Socket _inner;
  final Duration _deadline;
  final void Function()? _onDead;
  final void Function()? _onCutReport;
  late final StreamController<Uint8List> _out;
  late final StreamSubscription<Uint8List> _sub;
  late HeaderTracker _scanner;
  bool _dead = false;

  void _markDead() {
    if (_dead) return;
    _dead = true;
    _onDead?.call();
  }

  void _onInnerData(Uint8List chunk) {
    if (_dead) return;
    _scanner.track(chunk);
    if (!_dead && !_out.isClosed) _out.add(chunk);
  }

  void _onInnerGone() {
    _markDead();
    _scanner.retire();
    if (!_out.isClosed) _out.close();
  }

  /// Stops the deadline clock without touching the connection - the feed's
  /// close and the consumer's departure use it; the socket itself belongs
  /// to the owning server's close.
  void stopClock() {
    _scanner.stopClock();
  }

  /// Reserved bytes of the wrapped tracker's tracked header-line
  /// buffer - for tests only: the deterministic memory witness reads it
  /// through this wrapper, the exact object the plain door builds.
  // التغليفة أقصر طريق من الشاهد إلى نسخة الفاحص على الباب العادي:
  // الموضع الذي يصنعه الكود نفسه (قبول التلقيمة يغلّف، والغلاف يبني
  // الفاحص) بلا استيراد داخلي إضافي وبلا توسيع سطح الحزمة
  int get candidateReservedBytes => _scanner.candidateReservedBytes;

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _out.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  void add(List<int> data) => _inner.add(data);

  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      _inner.addError(error, stackTrace);

  @override
  Future<void> addStream(Stream<List<int>> stream) => _inner.addStream(stream);

  @override
  void write(Object? object) => _inner.write(object);

  @override
  void writeAll(Iterable objects, [String separator = '']) =>
      _inner.writeAll(objects, separator);

  @override
  void writeln([Object? object = '']) => _inner.writeln(object);

  @override
  void writeCharCode(int charCode) => _inner.writeCharCode(charCode);

  @override
  Encoding get encoding => _inner.encoding;

  @override
  set encoding(Encoding value) => _inner.encoding = value;

  @override
  Future flush() => _inner.flush();

  @override
  Future close() => _inner.close();

  @override
  Future get done => _inner.done;

  @override
  bool setOption(SocketOption option, bool enabled) =>
      _inner.setOption(option, enabled);

  @override
  Uint8List getRawOption(RawSocketOption option) => _inner.getRawOption(option);

  @override
  void setRawOption(RawSocketOption option) => _inner.setRawOption(option);

  @override
  int get port => _inner.port;

  @override
  int get remotePort => _inner.remotePort;

  @override
  InternetAddress get address => _inner.address;

  @override
  InternetAddress get remoteAddress => _inner.remoteAddress;

  @override
  dynamic noSuchMethod(Invocation invocation) {
    // أعضاء Stream الأخرى غير المُمرَّرة تُرفض مسمّاة كما في سلف الغلاف
    // - الاتصال المُسلَّم عبر هذا الغلاف يُستهلك من HttpServer فحسب
    throw UnsupportedError(
      'HeaderDeadlineSocket: ${invocation.memberName} is not implemented',
    );
  }

  @override
  void destroy() {
    _markDead();
    _scanner.retire();
    _inner.destroy();
    if (!_out.isClosed) _out.close();
  }
}
