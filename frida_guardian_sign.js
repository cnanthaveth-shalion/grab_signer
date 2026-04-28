/**
 * Frida: firma Guardian vía com.component.secure.H.d(String).
 *
 * Esperar a que com.component.secure.H esté cargada alinea la barrera con el módulo
 * de seguridad (misma clase que firma); no se usa ninguna clase Dagger auxiliar.
 *
 * Referencias:
 * - GuardianSDK.g() → Context estático (s_AppContext)
 * - H.d(String) → native nb(str, false)
 */

(function () {
  'use strict';

  /** Única clase para barrera de carga y firma (solo d(String), sin b()). */
  var SECURE_H = 'com.component.secure.H';
  var GUARDIAN = 'com.component.secure.GuardianSDK';

  var DEFAULT_WAIT_MS = 60000;
  var POLL_MS = 50;

  function normalizeToJavaString(payload) {
    var JString = Java.use('java.lang.String');
    var StandardCharsets = Java.use('java.nio.charset.StandardCharsets');

    if (payload === null || payload === undefined) {
      return JString.$new('');
    }

    if (payload instanceof Array) {
      var len = payload.length;
      var ByteArray = Java.use('[B');
      var raw = ByteArray.$new(len);
      for (var i = 0; i < len; i++) {
        raw[i] = (payload[i] & 0xff);
      }
      return JString.$new(raw, StandardCharsets.ISO_8859_1.value);
    }

    if (typeof Buffer !== 'undefined' && Buffer.isBuffer && Buffer.isBuffer(payload)) {
      var b = Java.array('byte', Array.prototype.slice.call(payload, 0));
      return JString.$new(b, StandardCharsets.ISO_8859_1.value);
    }

    if (typeof payload === 'string') {
      return JString.$new(payload);
    }

    throw new Error('sign: tipo no soportado; use string, Buffer, o array de enteros 0–255');
  }

  /** Si GuardianSDK.g() es null, intenta ApplicationContext actual. */
  function getApplicationContextFallback() {
    try {
      var app = Java.use('android.app.ActivityThread').currentApplication();
      if (app !== null) {
        return app.getApplicationContext();
      }
    } catch (e) { /* ignore */ }
    return null;
  }

  /**
   * No usar un "probe" aparte (Java.use(String)) antes de perform: en Frida 17 ese
   * patrón dentro de Promise/setTimeout a veces da falso negativo y nunca llega a
   * esta rutina, aunque Java.perform funcione en la REPL. Solo esperamos el global
   * Java y luego Java.use(SECURE_H) dentro de Java.perform con reintentos.
   */
  function waitForClassLoaded(timeoutMs) {
    var deadline = Date.now() + (timeoutMs || DEFAULT_WAIT_MS);
    return new Promise(function step(resolve, reject) {
      if (typeof Java === 'undefined') {
        if (Date.now() >= deadline) {
          reject(new Error(
            'Timeout: Java no definido (spawn: resume antes del script; USB OK?)'
          ));
          return;
        }
        setTimeout(function () {
          step(resolve, reject);
        }, POLL_MS);
        return;
      }
      try {
        Java.perform(function () {
          try {
            Java.use(SECURE_H);
            resolve();
          } catch (e) {
            if (Date.now() >= deadline) {
              reject(new Error('Timeout esperando clase ' + SECURE_H + ': ' + e));
            } else {
              setTimeout(function () {
                step(resolve, reject);
              }, POLL_MS);
            }
          }
        });
      } catch (outer) {
        if (Date.now() >= deadline) {
          reject(outer);
        } else {
          setTimeout(function () {
            step(resolve, reject);
          }, POLL_MS);
        }
      }
    });
  }

  function signImpl(payload) {
    var GuardianSDK = Java.use(GUARDIAN);
    var ctx = GuardianSDK.g();
    if (ctx === null) {
      ctx = getApplicationContextFallback();
    }
    if (ctx === null) {
      throw new Error('Context null: GuardianSDK.init / l() no ha guardado s_AppContext aún');
    }

    var SecureH = Java.use(SECURE_H);
    var instance = SecureH.$new(ctx);
    var jPayload = normalizeToJavaString(payload);
    var out = instance.d(jPayload);
    return out !== null ? out.toString() : null;
  }

  rpc.exports = {
    /** Espera a que com.component.secure.H esté cargada. */
    wait: function (timeoutMs) {
      return waitForClassLoaded(timeoutMs || DEFAULT_WAIT_MS);
    },

    /** Firma con H.d(String). payload: string o bytes como array de enteros 0–255. */
    sign: function (payload) {
      return new Promise(function (resolve, reject) {
        waitForClassLoaded(DEFAULT_WAIT_MS)
          .then(function () {
            Java.perform(function () {
              try {
                resolve(signImpl(payload));
              } catch (err) {
                reject(err);
              }
            });
          })
          .catch(reject);
      });
    },

    /** Depuración: clase del Context devuelto por GuardianSDK.g(). */
    getContextClassName: function () {
      return new Promise(function (resolve, reject) {
        waitForClassLoaded(DEFAULT_WAIT_MS)
          .then(function () {
            Java.perform(function () {
              try {
                var GuardianSDK = Java.use(GUARDIAN);
                var ctx = GuardianSDK.g();
                resolve(ctx !== null ? ctx.getClass().getName() : null);
              } catch (e) {
                reject(e);
              }
            });
          })
          .catch(reject);
      });
    }
  };
})();
