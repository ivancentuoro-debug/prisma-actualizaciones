// Prisma para Samsung: cifrado del emparejamiento (lo usan la tele, emparejar.js, y la pagina del movil/portatil,
// enviar-a-tele.html). Necesita nacl (tweetnacl, nacl.min.js, el mismo que lleva la app).
//
// Como va (ninguna clave viaja en claro):
//  1. La tele inventa un codigo de 12 cifras al azar (crypto.getRandomValues) y lo ensena en pantalla: «4829 1350 7266».
//  2. El codigo se estira (SHA-512 encadenado 4096 veces) y de ahi salen, por separado, el TEMA de ntfy.sh (buzon
//     publico, de un solo uso) y la CLAVE de cifrado: probar codigos a ciegas sale caro tambien partiendo del tema. Quien no tenga el codigo ni
//     encuentra el buzon (ntfy no deja listar temas) ni puede leerlo.
//  3. El movil/portatil cifra el codigo PRISMA1 con nacl.secretbox (XSalsa20-Poly1305) y lo deja en el buzon.
//  4. La tele lo baja, lo descifra, comprueba que es un PRISMA1 valido, lo guarda y contesta «recibido» (sin datos).
//  El codigo caduca a los 10 minutos y no se reutiliza (40 bits de azar + buzon efimero de ntfy, 12 h como mucho).
// ES5, sin dependencias aparte de nacl.
(function (raiz) {
  'use strict';
  var N = raiz.nacl;
  var ITER = 4096;
  var NTFY = raiz.CINE_NTFY_BASE || 'https://ntfy.sh/';     // (pruebas: un ntfy falso local; nunca el de verdad)

  function utf8(s) { var b = unescape(encodeURIComponent(String(s))), u = new Uint8Array(b.length), i; for (i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function deUtf8(u) { var s = '', i; for (i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return decodeURIComponent(escape(s)); }
  function b64(u) { var s = '', i; for (i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function deB64(t) { var s = atob(String(t)), u = new Uint8Array(s.length), i; for (i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); return u; }
  function hex(u) { var s = '', i; for (i = 0; i < u.length; i++) s += (u[i] < 16 ? '0' : '') + u[i].toString(16); return s; }
  function junta(a, b) { var u = new Uint8Array(a.length + b.length); u.set(a, 0); u.set(b, a.length); return u; }

  function normalizar(c) { return String(c || '').replace(/\D+/g, ''); }
  function valido(c) { return /^\d{12}$/.test(normalizar(c)); }
  function codigoNuevo() {
    var u = new Uint32Array(3), s = '', i;
    (raiz.crypto || raiz.msCrypto).getRandomValues(u);
    for (i = 0; i < 3; i++) s += ('0000' + (u[i] % 10000)).slice(-4);
    return s;
  }
  function bonito(c) { c = normalizar(c); return c.slice(0, 4) + ' ' + c.slice(4, 8) + ' ' + c.slice(8, 12); }
  // (revision 01-12) TODO sale del codigo ESTIRADO (4096 vueltas): antes el tema era UN hash del codigo, y quien viera el
  // nombre del tema (p. ej. el operador de ntfy) sacaba el codigo probando 10^12 hashes baratos y ya tenia la clave.
  // Ahora cada intento cuesta 4097 SHA-512. Se recuerda el ultimo codigo para no repetir el calculo en cada sondeo.
  var memo = { c: null, s: null };
  function estirar(c) {
    c = normalizar(c);
    if (memo.c === c) return memo.s;
    var cod = utf8(c), h = N.hash(utf8('prisma-tele|v2|' + c)), i;
    for (i = 0; i < ITER; i++) h = N.hash(junta(h, cod));
    memo.c = c; memo.s = h;
    return h;
  }
  function tema(c) { return 'prisma-tv-' + hex(N.hash(junta(utf8('tema|'), estirar(c)))).slice(0, 32); }
  function clave(c) { return N.hash(junta(utf8('clave|'), estirar(c))).subarray(0, 32); }
  function cifrar(texto, c, k) {
    k = k || clave(c);
    var n = N.randomBytes(24);
    return JSON.stringify({ v: 2, n: b64(n), c: b64(N.secretbox(utf8(texto), n, k)) });
  }
  function descifrar(json, c, k) {
    try {
      var o = typeof json === 'string' ? JSON.parse(json) : json;
      if (!o || o.v !== 2) return null;
      var m = N.secretbox.open(deB64(o.c), deB64(o.n), k || clave(c));
      return m ? deUtf8(m) : null;
    } catch (e) { return null; }
  }
  // lo mismo que leerCodigo de prisma-pc.js: «PRISMA1:» + base64 de { v:1, config:{...}, perfil }
  function leerPrisma1(txt) {
    var s = String(txt || '').replace(/^﻿/, ''), m = /PRISMA1:([A-Za-z0-9+\/=_\s-]+)/.exec(s), o, c;
    if (!m) return null;
    s = m[1].replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    try { o = JSON.parse(deUtf8(deB64(s))); } catch (e) { return null; }
    if (!o || o.v !== 1 || !o.config || typeof o.config !== 'object') return null;
    c = o.config;
    if (typeof c.streams !== 'string' || !/^https:\/\//.test(c.streams) || typeof c.meta !== 'string') return null;
    var amigo = !!c.amigo;   // (1.41.6) la marca se devuelve aparte (cascara.js la guarda al emparejar) y se quita de la config
    delete c.cachePC; delete c.amigo;
    c.cacheTele = 'http://127.0.0.1:9';     // en la Samsung no hay cache de la tele: que falle al momento
    var r = { config: c, perfil: /^(ivan|eva|invitados)$/.test(o.perfil || '') ? o.perfil : '' };
    if (amigo) r.amigo = true;
    return r;
  }

  raiz.CINE_EMPAREJAR = { NTFY: NTFY, normalizar: normalizar, valido: valido, codigoNuevo: codigoNuevo, bonito: bonito, tema: tema, clave: clave,
    cifrar: cifrar, descifrar: descifrar, leerPrisma1: leerPrisma1, utf8: utf8, deUtf8: deUtf8, b64: b64, deB64: deB64, hex: hex };
})(typeof window !== 'undefined' ? window : this);
