(function () {
  "use strict";

  var STORE  = "liftoff-site-key";
  var SALT = b64("SN9hKG71tg6tHty+REydsQ==");
  var ITER = 600000;
  var VERIFY = b64("SkNFMfn3n06fZq3Woac3Z1Ay2pbC3sq7ToyyJLWEcRw09B42PA8trnojl/os");
  var OK     = "jc-private-ok";

  var subtle = (window.crypto && window.crypto.subtle) || null;
  var KEY = null;                       /* the live CryptoKey, once we have it */

  function b64(s) {
    var bin = atob(s), u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  function b64out(u) {
    var s = "", a = new Uint8Array(u);
    for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s);
  }
  function read()   { try { return localStorage.getItem(STORE); } catch (e) { return null; } }
  function write(v) { try { v === null ? localStorage.removeItem(STORE) : localStorage.setItem(STORE, v); } catch (e) {} }

  /* passphrase -> AES key */
  function derive(pass) {
    return subtle.importKey("raw", new TextEncoder().encode(String(pass).trim()),
                            "PBKDF2", false, ["deriveKey"])
      .then(function (base) {
        return subtle.deriveKey({ name: "PBKDF2", salt: SALT, iterations: ITER, hash: "SHA-256" },
                                base, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
      });
  }

  /* "JCE1" | iv(12) | ciphertext||tag  ->  plaintext bytes */
  function open(buf, k) {
    var a = new Uint8Array(buf);
    if (a.length < 32 || a[0] !== 74 || a[1] !== 67 || a[2] !== 69 || a[3] !== 49)
      return Promise.reject(new Error("not a private file"));
    return subtle.decrypt({ name: "AES-GCM", iv: a.slice(4, 16) }, k, a.slice(16));
  }

  function check(k) {                   /* does this key open the verifier? */
    return open(VERIFY.buffer, k)
      .then(function (p) { return new TextDecoder().decode(p) === OK; })
      .catch(function () { return false; });
  }

  // Restore a remembered key for this origin.
  var ready = (function () {
    if (!subtle) return Promise.resolve(false);
    var saved = read();
    var step = saved
      ? subtle.importKey("raw", b64(saved), "AES-GCM", true, ["decrypt"])
          .then(function (k) { return check(k).then(function (ok) { if (ok) KEY = k; return ok; }); })
          .catch(function () { return false; })
      : Promise.resolve(false);

    return step;
  })();

  function unlock(pass) {
    if (!subtle) return Promise.resolve(false);
    return derive(pass).then(function (k) {
      return check(k).then(function (ok) {
        if (!ok) return false;
        KEY = k;
        return subtle.exportKey("raw", k).then(function (raw) { write(b64out(raw)); return true; });
      });
    }).catch(function () { return false; });
  }

  /* Fetch a .enc and give back what is inside it. */
  /* A page opened from disk (file://) cannot fetch its .enc files: the browser blocks it.
     Say so, and say where the page does open, instead of "Failed to fetch". */
  var LOCAL = location.protocol === "file:";
  var LOCAL_URL = "http://localhost:8791/" + location.pathname.split("/").pop();
  var LOCAL_MSG = "this page was opened as a file, and a browser will not let a file read its encrypted parts. " +
                  "Open " + LOCAL_URL + " instead (run  python3 -m http.server 8791  in the site folder), or use the live site.";

  function bytes(url) {
    if (!KEY) return Promise.reject(new Error("locked"));
    if (LOCAL) return Promise.reject(new Error(LOCAL_MSG));
    return fetch(url, { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(url + " — " + r.status);
      return r.arrayBuffer();
    }).then(function (buf) { return open(buf, KEY); });
  }

  window.JCPrivate = {
    ready:    ready,
    supported: !!subtle,
    local:    LOCAL,              /* opened from file:// — nothing can be decrypted here */
    localUrl: LOCAL_URL,          /* where the same page does open */
    unlocked: function () { return !!KEY; },
    unlock:   unlock,
    lock:     function () { KEY = null; write(null); },
    bytes:    bytes,
    text:     function (url) { return bytes(url).then(function (b) { return new TextDecoder().decode(b); }); },
    json:     function (url) { return this.text(url).then(JSON.parse); },
    blobUrl:  function (url, type) {
      return bytes(url).then(function (b) { return URL.createObjectURL(new Blob([b], { type: type || "application/octet-stream" })); });
    }
  };
})();
