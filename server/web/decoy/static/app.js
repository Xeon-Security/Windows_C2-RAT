// Replay — 세션 리플레이/제품 분석 SDK (데코이 사이트용 no-op 스텁)
// 실제 네트워크 호출 없음: 능동 프로브가 기대하는 SDK 표면만 노출한다.
(function (global) {
  "use strict";
  var sdk = {
    version: "2.4.1",
    init: function (opts) { return this; },
    track: function (event, props) { return this; },
    identify: function (userId, traits) { return this; },
    startReplay: function () { return this; },
    stopReplay: function () { return this; },
    setSampleRate: function (rate) { return this; }
  };
  global.replaysdk = sdk;
  if (typeof global.define === "function" && global.define.amd) {
    global.define(function () { return sdk; });
  }
})(typeof window !== "undefined" ? window : this);
