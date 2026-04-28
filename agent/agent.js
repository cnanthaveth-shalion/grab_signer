/**
 * Frida 17 + frida-java-bridge 7 — firma via reflection pura.
 *
 * DIAGNÓSTICO PREVIO CONFIRMADO:
 *  - H.$new(ctx) ✓
 *  - inst.class.getName() ✓  (usar .class, NO .getClass())
 *  - H_cls.d === undefined   (frida-java-bridge 7 usa 'd' internamente → colisión)
 *  ⟹ invocar d() via getDeclaredMethods() + m.invoke(inst, [arg])
 */

import Java from 'frida-java-bridge';

const SECURE_H       = 'com.component.secure.H';
const DEFAULT_WAIT_MS = 60_000;
const POLL_MS         = 50;

function waitForClassLoaded(timeoutMs) {
  const deadline = Date.now() + (timeoutMs || DEFAULT_WAIT_MS);
  return new Promise(function step(resolve, reject) {
    try {
      Java.perform(() => {
        try {
          Java.use(SECURE_H);
          resolve();
        } catch (e) {
          if (Date.now() >= deadline) reject(new Error('Timeout waiting for H: ' + e));
          else setTimeout(() => step(resolve, reject), POLL_MS);
        }
      });
    } catch (outer) {
      if (Date.now() >= deadline) reject(outer);
      else setTimeout(() => step(resolve, reject), POLL_MS);
    }
  });
}

/**
 * Obtiene la instancia de H usando el constructor directo.
 * El Context viene de ActivityThread.currentApplication().
 */
function makeHInstance() {
  const ctx = Java.use('android.app.ActivityThread')
    .currentApplication()
    .getApplicationContext();
  return Java.use(SECURE_H).$new(ctx);
}

/**
 * Invoca el método de firma (DEX: "b", JADX: "d") via reflection pura.
 *
 * Reglas frida-java-bridge 7:
 *  - inst.class  (NO inst.getClass())
 *  - .toString() === '...'  (NO .equals('...') con string JS)
 *  - m.invoke(inst, [arg])  (varargs JS directo)
 *  - Saltar métodos nativos 'na'/'nb' (tienen misma firma String→String)
 */
function invokeSigningMethod(inst, jStr) {
  const cls     = inst.class;
  const methods = cls.getDeclaredMethods();

  for (let i = 0; i < methods.length; i++) {
    const m     = methods[i];
    const mName = m.getName().toString();

    // Los helpers nativos tienen la misma firma String→String; los saltamos
    if (mName === 'na' || mName === 'nb') continue;

    const params = m.getParameterTypes();
    if (params.length !== 1) continue;

    // .toString() === en lugar de Java .equals() — frida-java-bridge 7 requiere esto
    if (params[0].getName().toString() !== 'java.lang.String') continue;
    if (m.getReturnType().getName().toString() !== 'java.lang.String') continue;

    m.setAccessible(true);
    const result = m.invoke(inst, [jStr]);
    send({ type: 'info', method: mName });
    return result;
  }
  throw new Error('No se encontró método String→String (no nativo) en ' + SECURE_H);
}

// ─── RPC ─────────────────────────────────────────────────────────────────────

rpc.exports = {

  wait(timeoutMs) {
    return waitForClassLoaded(timeoutMs || DEFAULT_WAIT_MS);
  },

  /**
   * Lista métodos de una clase via reflection.
   * En Python: exports_sync.debug_methods('com.component.secure.H')
   */
  // eslint-disable-next-line camelcase
  debug_methods(className) {
    return new Promise((resolve, reject) => {
      Java.perform(() => {
        try {
          const cls     = Java.use(className).class;
          const methods = cls.getDeclaredMethods();
          const out     = [];
          for (let i = 0; i < methods.length; i++) {
            out.push(methods[i].toString());
          }
          resolve(out);
        } catch (e) { reject(e); }
      });
    });
  },

  /**
   * Diagnóstico exhaustivo.
   * En Python: exports_sync.diagnose('payload-test')
   */
  diagnose(payload) {
    return new Promise((resolve, reject) => {
      waitForClassLoaded(DEFAULT_WAIT_MS).then(() => {
        Java.perform(() => {
          const log     = (step, msg) => send({ type: 'diag', step, msg });
          const results = {};

          // 1 — Java.use
          let H_cls;
          try {
            H_cls = Java.use(SECURE_H);
            log(1, 'Java.use(H) OK');
            results.step1 = 'ok';
          } catch (e) { results.step1 = 'FAIL: ' + e; }

          // 2 — Context
          let ctx;
          try {
            const app = Java.use('android.app.ActivityThread').currentApplication();
            ctx = app.getApplicationContext();
            log(2, 'Context OK: ' + ctx.getClass().getName());
            results.step2 = 'ok';
          } catch (e) { results.step2 = 'FAIL: ' + e; log(2, 'FAIL: ' + e); }

          // 3 — H.$new(ctx)
          let hInst;
          if (H_cls && ctx) {
            try {
              hInst = H_cls.$new(ctx);
              log(3, 'H.$new(ctx) OK');
              results.step3 = 'ok';
            } catch (e) { results.step3 = 'FAIL: ' + e; log(3, 'FAIL: ' + e); }
          }

          // 4 — inst.class (NO getClass)
          let hCls;
          if (hInst) {
            try {
              hCls = hInst.class;
              log(4, 'inst.class OK: ' + hCls.getName());
              results.step4 = 'ok';
            } catch (e) { results.step4 = 'FAIL: ' + e; log(4, 'FAIL: ' + e); }
          }

          // 5 — getDeclaredMethods
          let signingMethod;
          if (hCls) {
            try {
              const methods = hCls.getDeclaredMethods();
              log(5, 'getDeclaredMethods count = ' + methods.length);
              for (let i = 0; i < methods.length; i++) {
                let mName = '?', paramStr = '?', retStr = '?';
                try {
                  const m  = methods[i];
                  mName    = m.getName().toString();        // .toString() — NO .equals()
                  const params = m.getParameterTypes();
                  paramStr = params.length > 0 ? params[0].getName().toString() : '';
                  retStr   = m.getReturnType().getName().toString();
                  log(5, '  method[' + i + '] = ' + mName + '(' + paramStr + ') → ' + retStr);

                  // Saltar nativos; usar .toString() === para comparar
                  if (mName !== 'na' && mName !== 'nb'
                      && params.length === 1
                      && paramStr === 'java.lang.String'
                      && retStr   === 'java.lang.String') {
                    signingMethod = m;
                    log(5, '  ↑ CANDIDATO FIRMA: ' + mName);
                  }
                } catch (inner) {
                  log(5, '  method[' + i + '] ERROR: ' + inner + ' (name=' + mName + ')');
                }
              }
              results.step5 = signingMethod
                ? 'ok (method=' + signingMethod.getName().toString() + ')'
                : 'FAIL: no candidato';
            } catch (e) { results.step5 = 'FAIL: ' + e; log(5, 'FAIL: ' + e); }
          }

          // 6 — invoke
          if (signingMethod && hInst) {
            const JString = Java.use('java.lang.String');
            const jStr    = JString.$new(String(payload));
            try {
              signingMethod.setAccessible(true);
              const out = signingMethod.invoke(hInst, [jStr]);
              // out es un java.lang.Object (wrapper de String); .toString() lo convierte
              const outStr = out !== null ? out.toString() : null;
              log(6, 'invoke([jStr]) OK: ' + outStr);
              results.step6 = 'ok:' + outStr;
            } catch (e) {
              log(6, 'invoke([jStr]) FAIL: ' + e);
              results.step6 = 'FAIL: ' + e;
            }
          }

          // 7 — Java.choose (inst.class sigue funcionando?)
          Java.choose(SECURE_H, {
            onMatch(inst) {
              if (results.step7) return;
              try {
                results.step7 = 'ok: ' + inst.class.getName();
                log(7, 'choose onMatch, class = ' + inst.class.getName());
              } catch (e) { results.step7 = 'onMatch FAIL: ' + e; log(7, 'FAIL: ' + e); }
            },
            onComplete() { if (!results.step7) results.step7 = 'no instances'; resolve(results); }
          });
        });
      }).catch(reject);
    });
  },

  sign(payload) {
    return new Promise((resolve, reject) => {
      waitForClassLoaded(DEFAULT_WAIT_MS).then(() => {
        Java.perform(() => {
          try {
            const JString = Java.use('java.lang.String');
            let jStr;
            if (Array.isArray(payload)) {
              const Charset = Java.use('java.nio.charset.StandardCharsets');
              const raw     = Java.use('[B').$new(payload.length);
              for (let i = 0; i < payload.length; i++) raw[i] = payload[i] & 0xff;
              jStr = JString.$new(raw, Charset.ISO_8859_1.value);
            } else {
              jStr = JString.$new(String(payload));
            }

            const inst   = makeHInstance();
            const result = invokeSigningMethod(inst, jStr);
            resolve(result !== null ? result.toString() : null);
          } catch (e) { reject(e); }
        });
      }).catch(reject);
    });
  },
};
