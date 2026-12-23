"use strict";

var assert = require('assert');
var http = require('http');
var utils = require('../../../lib/utils');
var mergeConfig = require('../../../lib/core/mergeConfig');
var defaults = require('../../../lib/defaults');
var validator = require('../../../lib/helpers/validator');
var dispatchRequest = require('../../../lib/core/dispatchRequest');
var AxiosError = require('../../../lib/core/AxiosError');
var axios = require('../../../index');

describe("Prototype Pollution Protection", function () {
  function clearPollution() {
    // Clean up any pollution that might have occurred
    delete Object.prototype.polluted;
    delete Object.prototype.transport;
    delete Object.prototype.transformRequest;
    delete Object.prototype.transformResponse;
    delete Object.prototype.formSerializer;
    delete Object.prototype.env;
    delete Object.prototype.parseReviver;
    delete Object.prototype.adapter;
    delete Object.prototype.validateStatus;
    delete Object.prototype.data;
    delete Object.prototype.auth;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.baseURL;
    delete Object.prototype.url;
    delete Object.prototype.allowAbsoluteUrls;
    delete Object.prototype.socketPath;
    delete Object.prototype.beforeRedirect;
    delete Object.prototype.insecureHTTPParser;
    delete Object.prototype.xsrfHeaderName;
    delete Object.prototype.xsrfCookieName;
    delete Object.prototype.withXSRFToken;
    delete Object.prototype.headers;
    delete Object.prototype.params;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.timeout;
    delete Object.prototype.common;
    delete Object.prototype.get;
    delete Object.prototype.set;
    delete Object.prototype.post;
    delete Object.prototype.customNested;
    delete Object.prototype.serialize;
    delete Object.prototype.encode;
    delete Object.prototype.method;
    delete Object.prototype.config;
    delete Object.prototype.visitor;
    delete Object.prototype.synchronous;
    delete Object.prototype.runWhen;
  }

  function configStubAdapter(store) {
    return function adapter(config) {
      store.config = config;

      return Promise.resolve({
        data: '',
        status: 200,
        statusText: 'OK',
        headers: {},
        config: config
      });
    };
  }

  // Defensive: clear before and after each test so pollution leaking from
  // another suite (or a failed assertion) cannot affect the next test.
  beforeEach(clearPollution);
  afterEach(clearPollution);

  describe("utils.merge", function () {
    it("should filter __proto__ key at top level", function () {
      const result = utils.merge(
        {},
        { __proto__: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "__proto__"), false);
    });

    it("should filter constructor key at top level", function () {
      const result = utils.merge(
        {},
        { constructor: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "constructor"), false);
    });

    it("should filter prototype key at top level", function () {
      const result = utils.merge(
        {},
        { prototype: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "prototype"), false);
    });

    it("should filter __proto__ key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            __proto__: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "__proto__"), false);
    });

    it("should filter constructor key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            constructor: { prototype: { polluted: "nested" } },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "constructor"), false);
    });

    it("should filter prototype key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            prototype: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "prototype"), false);
    });

    it("should filter dangerous keys in deeply nested objects", function () {
      const result = utils.merge(
        {},
        {
          level1: {
            level2: {
              __proto__: { polluted: "deep" },
              prototype: { polluted: "deep" },
              safe: "value",
            },
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.level1.level2.safe, "value");
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result.level1.level2, "__proto__"),
        false,
      );
    });

    it("should still merge regular properties correctly", function () {
      const result = utils.merge({ a: 1, b: { c: 2 } }, { b: { d: 3 }, e: 4 });

      assert.strictEqual(result.a, 1);
      assert.strictEqual(result.b.c, 2);
      assert.strictEqual(result.b.d, 3);
      assert.strictEqual(result.e, 4);
    });

    it("should handle JSON.parse payloads safely", function () {
      const malicious = JSON.parse('{"__proto__": {"polluted": "yes"}}');
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "__proto__"), false);
    });

    it("should handle nested JSON.parse payloads safely", function () {
      const malicious = JSON.parse(
        '{"headers": {"constructor": {"prototype": {"polluted": "yes"}}}}',
      );
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "constructor"), false);
    });

    // CVE-2026-44490: the accumulator used to be a plain `{}`, so every value
    // produced by `merge` - config objects, header bags, `proxy` descriptors -
    // inherited from `Object.prototype` and served polluted keys back to axios
    // as if the caller had supplied them.
    it("should return a result that does not inherit from Object.prototype", function () {
      Object.prototype.polluted = "attacker";

      var result = utils.merge({}, { safe: "value" });

      assert.strictEqual(Object.getPrototypeOf(result), null);
      assert.strictEqual(result.polluted, undefined);
      assert.strictEqual(result.safe, "value");
    });

    // The merge target used to be read with `result[key]`, which resolved
    // through the prototype chain: a polluted `Object.prototype.<key>` object
    // became the merge target and leaked all of its properties into the result.
    it("should not merge into a target inherited from Object.prototype", function () {
      Object.prototype.headers = { "x-polluted": "yes" };

      var result = utils.merge({}, { headers: { Accept: "application/json" } });

      assert.strictEqual(result.headers.Accept, "application/json");
      assert.strictEqual(result.headers["x-polluted"], undefined);
    });

    it("should not absorb polluted nested objects when the key is absent from inputs", function () {
      Object.prototype.customNested = { evil: "yes" };

      var result = utils.merge({}, { safe: "value" });

      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "customNested"), false);
      assert.strictEqual(result.customNested, undefined);
      assert.strictEqual(result.safe, "value");
    });

    it("should create nested plain objects that do not inherit proxy credentials", function () {
      Object.prototype.auth = "polluted";
      Object.prototype.username = "polluted-user";
      Object.prototype.password = "polluted-pass";

      var result = utils.merge({}, {
        proxy: {
          host: "localhost",
          nested: {
            enabled: true
          }
        }
      });

      assert.strictEqual(Object.getPrototypeOf(result.proxy), null);
      assert.strictEqual(Object.getPrototypeOf(result.proxy.nested), null);
      assert.strictEqual(result.proxy.auth, undefined);
      assert.strictEqual(result.proxy.username, undefined);
      assert.strictEqual(result.proxy.password, undefined);
      assert.strictEqual(result.proxy.nested.auth, undefined);
    });

    it("should not copy polluted inherited header buckets into nested headers", function () {
      Object.prototype.common = { "x-polluted-common": "yes" };
      Object.prototype.get = { "x-polluted-get": "yes" };

      var result = utils.merge({}, {
        headers: {
          common: {
            Accept: "application/json"
          },
          get: {
            "x-own-get": "yes"
          }
        }
      });

      clearPollution();

      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(result.headers.get["x-own-get"], "yes");
      assert.strictEqual(result.headers.common["x-polluted-common"], undefined);
      assert.strictEqual(result.headers.get["x-polluted-get"], undefined);
      assert.strictEqual(Object.getPrototypeOf(result.headers), null);
      assert.strictEqual(Object.getPrototypeOf(result.headers.common), null);
      assert.strictEqual(Object.getPrototypeOf(result.headers.get), null);
    });
  });

  describe("mergeConfig", function () {
    it("should filter dangerous keys at top level", function () {
      const result = mergeConfig(
        {},
        {
          __proto__: { polluted: "yes" },
          constructor: { polluted: "yes" },
          prototype: { polluted: "yes" },
          url: "/api/test",
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.url, "/api/test");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in headers", function () {
      const result = mergeConfig(
        {},
        {
          headers: {
            __proto__: { polluted: "yes" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "__proto__"), false);
    });

    it("should filter dangerous keys in custom config properties", function () {
      const result = mergeConfig(
        {},
        {
          customProp: {
            __proto__: { polluted: "yes" },
            safe: "value",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.customProp.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.customProp, "__proto__"), false);
    });

    it("should create nested plain config objects that do not inherit proxy credentials", function () {
      Object.prototype.auth = "polluted";
      Object.prototype.username = "polluted-user";
      Object.prototype.password = "polluted-pass";

      var result = mergeConfig({}, {
        proxy: {
          host: "localhost",
          port: 4000
        }
      });

      assert.strictEqual(Object.getPrototypeOf(result.proxy), null);
      assert.strictEqual(result.proxy.auth, undefined);
      assert.strictEqual(result.proxy.username, undefined);
      assert.strictEqual(result.proxy.password, undefined);
    });

    it("should not merge polluted header buckets into the merged headers", function () {
      Object.prototype.common = { "x-polluted-common": "yes" };
      Object.prototype.get = { "x-polluted-get": "yes" };

      var result = mergeConfig(defaults, { url: "/users" });

      clearPollution();

      assert.strictEqual(result.headers.common["x-polluted-common"], undefined);
      assert.strictEqual(result.headers.get["x-polluted-get"], undefined);
      assert.strictEqual(result.headers.common.Accept, defaults.headers.common.Accept);
    });

    // CVE-2026-44490: `Object.defineProperty` probes the whole prototype chain
    // of its descriptor for `get` / `set`, so a polluted accessor turned the
    // `{value: ...}` literal used for the `hasOwnProperty` slot into an invalid
    // property descriptor and made every merge (i.e. every request) throw.
    it("should not throw when Object.prototype get and set are polluted", function () {
      var thrown = null;
      var result = null;

      Object.prototype.get = function () {};
      Object.prototype.set = function () {};

      try {
        result = mergeConfig({}, {
          url: "/users",
          headers: {
            common: {
              Accept: "application/json"
            }
          }
        });
      } catch (error) {
        thrown = error;
      }

      // Restore before mocha's own descriptor-using internals run again.
      clearPollution();

      assert.strictEqual(thrown, null, "mergeConfig threw: " + (thrown && thrown.message));
      assert.strictEqual(result.url, "/users");
      assert.strictEqual(result.headers.common.Accept, "application/json");
    });

    it("should not throw when Object.prototype.get is polluted with a non-function", function () {
      var thrown = null;
      var result = null;

      Object.prototype.get = "attacker";

      try {
        result = mergeConfig({}, { url: "/x", method: "get" });
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      assert.strictEqual(thrown, null, "mergeConfig threw: " + (thrown && thrown.message));
      assert.strictEqual(result.url, "/x");
      assert.strictEqual(result.method, "get");
      assert.strictEqual(typeof result.hasOwnProperty, "function");
    });

    it("should not inherit transport from Object.prototype", function () {
      Object.prototype.transport = { request: function () {} };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(result.hasOwnProperty("transport"), false);
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transport"),
        false
      );
    });

    it("should not inherit transformRequest from Object.prototype", function () {
      Object.prototype.transformRequest = function () { return "hijacked"; };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformRequest"),
        false
      );
    });

    it("should not inherit transformResponse from Object.prototype", function () {
      Object.prototype.transformResponse = function () { return "hijacked"; };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformResponse"),
        false
      );
    });

    it("should not inherit arbitrary keys from Object.prototype", function () {
      Object.prototype.polluted = "yes";
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "polluted"),
        false
      );
    });

    // The merge map walks every own key of either config, so a key owned by the
    // defaults (config1) is visited even when the request config (config2) only
    // inherits it. Without own-property guards the inherited value wins.
    it("should not let an inherited transformRequest override the configured one", function () {
      var original = function original() { return "original"; };
      Object.prototype.transformRequest = function polluted() { return "hijacked"; };

      var result = mergeConfig({ transformRequest: original }, { url: "/a" });

      assert.strictEqual(result.transformRequest, original);
      assert.strictEqual(result.transformRequest(), "original");
    });

    it("should not let an inherited transformResponse override the configured one", function () {
      var original = function original() { return "original"; };
      Object.prototype.transformResponse = function polluted() { return "hijacked"; };

      var result = mergeConfig({ transformResponse: original }, { url: "/a" });

      assert.strictEqual(result.transformResponse, original);
      assert.strictEqual(result.transformResponse(), "original");
    });

    it("should not let an inherited adapter override the configured adapter", function () {
      var original = function original() {};
      Object.prototype.adapter = function polluted() {};

      var result = mergeConfig({ adapter: original }, { url: "/a" });

      assert.strictEqual(result.adapter, original);
    });

    it("should not let an inherited transport override the configured transport", function () {
      var original = function original() {};
      Object.prototype.transport = function polluted() {};

      var result = mergeConfig({ transport: original }, { url: "/a" });

      assert.strictEqual(result.transport, original);
    });

    // validateStatus is merged with mergeDirectKeys, which used to probe the
    // whole prototype chain with `prop in config`.
    it("should not let an inherited validateStatus override the configured one", function () {
      var original = function original(status) { return status === 200; };
      Object.prototype.validateStatus = function polluted() { return true; };

      var result = mergeConfig({ validateStatus: original }, { url: "/a" });

      assert.strictEqual(result.validateStatus, original);
      assert.strictEqual(result.validateStatus(500), false);
    });

    it("should not let an inherited env override the configured env", function () {
      var ownFormData = function OwnFormData() {};
      Object.prototype.env = { FormData: function PollutedFormData() {} };

      var result = mergeConfig({ env: { FormData: ownFormData } }, { url: "/a" });

      assert.strictEqual(result.env.FormData, ownFormData);
    });

    it("should not take an inherited value for a config2-only key", function () {
      Object.prototype.data = "polluted";

      var result = mergeConfig({ data: "own" }, { url: "/a" });

      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "data"),
        false
      );
    });

    it("should still merge configs correctly", function () {
      const config1 = {
        baseURL: "https://api.example.com",
        timeout: 1000,
        headers: {
          common: {
            Accept: "application/json",
          },
        },
      };

      const config2 = {
        url: "/users",
        timeout: 5000,
        headers: {
          common: {
            "Content-Type": "application/json",
          },
        },
      };

      const result = mergeConfig(config1, config2);

      assert.strictEqual(result.baseURL, "https://api.example.com");
      assert.strictEqual(result.url, "/users");
      assert.strictEqual(result.timeout, 5000);
      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(
        result.headers.common["Content-Type"],
        "application/json",
      );
    });
  });

  // GHSA-q8qp-cvcw-x6jj: mergeConfig now returns a null-prototype object, so a
  // property that is not an own property of the merged config can never be
  // supplied by a polluted Object.prototype.
  describe("mergeConfig null-prototype structure", function () {
    it("should return an object whose prototype is null", function () {
      var merged = mergeConfig({ url: "/x" }, { method: "get" });

      assert.strictEqual(Object.getPrototypeOf(merged), null);
    });

    it("should preserve hasOwnProperty as a callable own slot", function () {
      var merged = mergeConfig({}, { url: "/x", method: "get" });

      assert.strictEqual(typeof merged.hasOwnProperty, "function");
      assert.strictEqual(merged.hasOwnProperty("url"), true);
      assert.strictEqual(merged.hasOwnProperty("method"), true);
      assert.strictEqual(merged.hasOwnProperty("bogus"), false);
    });

    it("should not expose the hasOwnProperty slot as an enumerable key", function () {
      var merged = mergeConfig({}, { url: "/x" });

      assert.strictEqual(Object.keys(merged).indexOf("hasOwnProperty"), -1);
      assert.strictEqual(JSON.stringify(merged), '{"url":"/x"}');
    });

    it("should not read arbitrary polluted keys off the merged config", function () {
      Object.prototype.polluted = "attacker";
      Object.prototype.baseURL = "http://attacker.example.com";
      Object.prototype.auth = { username: "attacker", password: "exfil" };
      Object.prototype.socketPath = "/tmp/attacker.sock";
      Object.prototype.beforeRedirect = function () {};
      Object.prototype.insecureHTTPParser = true;

      var merged = mergeConfig({ url: "/x" }, {});

      assert.strictEqual(merged.polluted, undefined);
      assert.strictEqual(merged.baseURL, undefined);
      assert.strictEqual(merged.auth, undefined);
      assert.strictEqual(merged.socketPath, undefined);
      assert.strictEqual(merged.beforeRedirect, undefined);
      assert.strictEqual(merged.insecureHTTPParser, undefined);
    });
  });

  // GHSA-q8qp-cvcw-x6jj: assertOptions used to look the validator up through
  // the prototype chain, so a polluted Object.prototype.<option> supplied a
  // non-function "validator" and produced a TypeError instead of the documented
  // AxiosError.
  describe("validator.assertOptions", function () {
    it("should not take a validator inherited from Object.prototype", function () {
      Object.prototype.polluted = "not a function";

      var thrown = null;
      try {
        validator.assertOptions({ polluted: true }, {}, false);
      } catch (error) {
        thrown = error;
      }

      assert.notStrictEqual(thrown, null);
      assert.strictEqual(thrown.code, "ERR_BAD_OPTION");
      assert.strictEqual(thrown.message, "Unknown option polluted");
    });

    it("should not throw for an unknown option when allowUnknown is set", function () {
      Object.prototype.polluted = "not a function";

      var thrown = null;
      try {
        validator.assertOptions({ polluted: true }, {}, true);
      } catch (error) {
        thrown = error;
      }

      assert.strictEqual(thrown, null);
    });

    it("should still run validators that the schema owns", function () {
      var thrown = null;
      try {
        validator.assertOptions({ silentJSONParsing: "nope" }, {
          silentJSONParsing: validator.validators.boolean
        }, false);
      } catch (error) {
        thrown = error;
      }

      assert.notStrictEqual(thrown, null);
      assert.strictEqual(thrown.code, "ERR_BAD_OPTION_VALUE");
    });
  });

  describe("defaults.transformRequest", function () {
    it("should not use a FormData constructor inherited from Object.prototype", function () {
      var used = false;

      function PollutedFormData() {
        used = true;
      }
      PollutedFormData.prototype.append = function append() {};

      Object.prototype.env = { FormData: PollutedFormData };

      var result = defaults.transformRequest[0]({ x: 1 }, { "Content-Type": "multipart/form-data" });

      assert.strictEqual(used, false);
      assert.strictEqual(result instanceof PollutedFormData, false);
    });

    it("should not use a form serializer visitor inherited from Object.prototype for multipart bodies", function () {
      var seen = [];

      Object.prototype.visitor = function pollutedVisitor(value, key, path, helpers) {
        seen.push(key);
        return helpers.defaultVisitor.call(this, value, key, path);
      };

      defaults.transformRequest[0]({ user: "john", secret: "s3cr3t" }, { "Content-Type": "multipart/form-data" });

      clearPollution();

      assert.deepStrictEqual(seen, []);
    });

    it("should not use a form serializer visitor inherited from Object.prototype for url-encoded bodies", function () {
      var seen = [];

      Object.prototype.visitor = function pollutedVisitor(value, key, path, helpers) {
        seen.push(key);
        return helpers.defaultVisitor.call(this, value, key, path);
      };

      var result = defaults.transformRequest[0](
        { user: "john", secret: "s3cr3t" },
        { "Content-Type": "application/x-www-form-urlencoded" }
      );

      clearPollution();

      assert.deepStrictEqual(seen, []);
      assert.strictEqual(result, "user=john&secret=s3cr3t");
    });
  });

  // CVE-2026-44490: a polluted `Object.prototype.get` / `.set` turns every
  // `{value: x}` descriptor literal into an invalid property descriptor, so each
  // `Object.defineProperty` site must use a descriptor that cannot inherit them.
  describe("Object.defineProperty descriptor literals", function () {
    it("should define AxiosError descriptors without inherited getter or setter keys", function () {
      var axiosErrorPath = require.resolve("../../../lib/core/AxiosError");
      var cached = require.cache[axiosErrorPath];
      var thrown = null;
      var reloaded = null;

      Object.prototype.get = function () {};
      Object.prototype.set = function () {};

      delete require.cache[axiosErrorPath];
      try {
        reloaded = require("../../../lib/core/AxiosError");
      } catch (error) {
        thrown = error;
      }
      // Keep the module instance every other suite (and lib/) already holds.
      require.cache[axiosErrorPath] = cached;

      clearPollution();

      assert.strictEqual(thrown, null, "AxiosError failed to load: " + (thrown && thrown.message));
      assert.strictEqual(reloaded.ERR_BAD_OPTION_VALUE, "ERR_BAD_OPTION_VALUE");
      assert.strictEqual(reloaded.prototype.isAxiosError, true);
    });

    it("should construct AxiosError when Object.prototype.get is polluted", function () {
      var thrown = null;
      var err = null;

      Object.prototype.get = "attacker";

      try {
        err = new AxiosError("hello", "ECODE");
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      assert.strictEqual(thrown, null);
      assert.strictEqual(err.message, "hello");
      assert.strictEqual(err.code, "ECODE");
      assert.strictEqual(err.isAxiosError, true);
    });

    it("should not throw in utils.extend when Object.prototype.get is polluted", function () {
      var thrown = null;
      var a = {};
      var b = { x: 1, fn: function fn() {} };

      Object.prototype.get = "attacker";

      try {
        utils.extend(a, b);
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      assert.strictEqual(thrown, null);
      assert.strictEqual(a.x, 1);
      assert.strictEqual(typeof a.fn, "function");
    });

    it("should not throw in utils.extend with thisArg when Object.prototype.get is polluted", function () {
      var thrown = null;
      var a = {};
      var ctx = { tag: "ctx" };
      var b = {
        method: function method() {
          return this.tag;
        }
      };

      Object.prototype.get = "attacker";

      try {
        utils.extend(a, b, ctx);
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      assert.strictEqual(thrown, null);
      assert.strictEqual(a.method(), "ctx");
    });

    it("should not throw in utils.inherits when Object.prototype.get is polluted", function () {
      var thrown = null;

      function Parent() {}
      function Child() {}

      Object.prototype.get = "attacker";

      try {
        utils.inherits(Child, Parent);
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      assert.strictEqual(thrown, null);
      assert.strictEqual(Child.prototype.constructor, Child);
      assert.strictEqual(Object.getPrototypeOf(Child.prototype), Parent.prototype);
    });

    it("should also be shielded against a polluted Object.prototype.set", function () {
      var thrown = null;
      var result = null;

      Object.prototype.set = "attacker";

      try {
        result = mergeConfig({}, { url: "/x" });
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      assert.strictEqual(thrown, null, "mergeConfig threw: " + (thrown && thrown.message));
      assert.strictEqual(result.url, "/x");
    });
  });

  describe("dispatchRequest header flattening", function () {
    function stubAdapter(store) {
      return function adapter(config) {
        store.headers = config.headers;

        return Promise.resolve({
          data: null,
          status: 200,
          statusText: "OK",
          headers: {},
          config: config
        });
      };
    }

    // CVE-2026-44490: the `common` / per-method header buckets used to be read
    // through the prototype chain, so a polluted `Object.prototype.common` (or
    // `.get`, `.post`, ...) injected headers into every outgoing request.
    it("should not pick up header buckets inherited from Object.prototype", function (done) {
      var store = {};
      var promise = null;
      var thrown = null;

      var config = {
        method: "get",
        url: "/users",
        headers: { "x-request": "request" },
        transformRequest: [],
        transformResponse: [],
        adapter: stubAdapter(store)
      };

      Object.prototype.common = { "x-polluted-common": "yes" };
      Object.prototype.get = { "x-polluted-get": "yes" };

      try {
        promise = dispatchRequest(config);
      } catch (error) {
        thrown = error;
      }

      // Restore synchronously: the adapter is invoked from inside
      // `dispatchRequest`, so everything under test has already run, and a
      // polluted prototype must never outlive it into mocha's own internals.
      clearPollution();

      if (thrown) {
        done(thrown);
        return;
      }

      promise.then(function () {
        assert.strictEqual(store.headers["x-request"], "request");
        assert.strictEqual(store.headers["x-polluted-common"], undefined);
        assert.strictEqual(store.headers["x-polluted-get"], undefined);
        done();
      }).catch(done);
    });

    it("should not inject polluted common/method headers into a request sent through axios", function (done) {
      var store = {};
      var promise = null;
      var thrown = null;

      var instance = axios.create({
        adapter: stubAdapter(store),
        headers: {
          common: {
            "x-own-common": "default"
          },
          post: {
            "x-own-post": "method"
          }
        }
      });

      Object.prototype.common = { "x-polluted-common": "yes" };
      Object.prototype.post = { "x-polluted-post": "yes" };

      try {
        promise = instance.post("/users", "body", {
          headers: { "x-request": "request" }
        });
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      if (thrown) {
        done(thrown);
        return;
      }

      promise.then(function () {
        assert.strictEqual(store.headers["x-polluted-common"], undefined);
        assert.strictEqual(store.headers["x-polluted-post"], undefined);
        assert.strictEqual(store.headers["x-own-common"], "default");
        assert.strictEqual(store.headers["x-own-post"], "method");
        assert.strictEqual(store.headers["x-request"], "request");
        done();
      }).catch(done);
    });

    // CVE-2026-44490 crash DoS: with `Object.prototype.get` / `.set` polluted
    // every request used to throw a synchronous TypeError instead of being sent.
    it("should prepare request headers without descriptor errors when get and set are polluted", function (done) {
      var store = {};
      var promise = null;
      var thrown = null;

      Object.prototype.get = function () {};
      Object.prototype.set = function () {};

      try {
        var instance = axios.create({
          adapter: stubAdapter(store),
          headers: {
            common: {
              Accept: "application/json"
            }
          }
        });

        promise = instance.get("/users");
      } catch (error) {
        thrown = error;
      }

      clearPollution();

      if (thrown) {
        done(new Error("polluted get/set broke request preparation: " + thrown.message));
        return;
      }

      promise.then(function () {
        assert.strictEqual(store.headers.Accept, "application/json");
        done();
      }).catch(done);
    });
  });

  describe("bodyless request aliases", function () {
    it("should not copy inherited data into bodyless request aliases", function (done) {
      var seenData = "unset";
      var promise = null;
      var thrown = null;

      Object.prototype.data = "polluted";

      try {
        promise = axios.get("/users", {
          adapter: function adapter(config) {
            seenData = config.data;

            return Promise.resolve({
              data: null,
              status: 200,
              statusText: "OK",
              headers: {},
              config: config
            });
          }
        });
      } catch (error) {
        thrown = error;
      }

      // Without request interceptors the adapter runs synchronously, so the
      // pollution can be removed before mocha's own code runs again.
      clearPollution();

      if (thrown) {
        done(thrown);
        return;
      }

      promise.then(function () {
        assert.strictEqual(seenData, undefined);
        done();
      }).catch(done);
    });

    it("should still forward an own data property on bodyless request aliases", function (done) {
      var seenData = "unset";

      axios.delete("/users", {
        data: { id: 1 },
        adapter: function adapter(config) {
          seenData = config.data;

          return Promise.resolve({
            data: null,
            status: 200,
            statusText: "OK",
            headers: {},
            config: config
          });
        }
      }).then(function () {
        assert.strictEqual(seenData, JSON.stringify({ id: 1 }));
        done();
      }).catch(done);
    });
  });

  describe("getUri params serializer", function () {
    function pollute(name, value) {
      var descriptor = Object.create(null);
      descriptor.value = value;
      descriptor.configurable = true;
      descriptor.writable = true;
      Object.defineProperty(Object.prototype, name, descriptor);
    }

    it("should not use an inherited serialize for a params serializer function", function () {
      pollute("serialize", function pollutedSerialize() {
        return "polluted=1";
      });

      var uri = axios.getUri({
        url: "/foo",
        params: { a: "b c" },
        paramsSerializer: function serialize(params) {
          return "safe=" + params.a;
        }
      });

      clearPollution();

      assert.strictEqual(uri, "/foo?safe=b c");
    });

    it("should not use an inherited serialize or encode for a placeholder params serializer", function () {
      pollute("serialize", function pollutedSerialize() {
        return "polluted=1";
      });
      pollute("encode", function pollutedEncode() {
        return "polluted";
      });

      var uri = axios.getUri({
        url: "/foo",
        params: { a: "b c" },
        paramsSerializer: {}
      });

      clearPollution();

      assert.strictEqual(uri, "/foo?a=b+c");
    });
  });

  describe("request method fallback", function () {
    var originalAdapter;

    beforeEach(function () {
      originalAdapter = axios.defaults.adapter;
    });

    afterEach(function () {
      axios.defaults.adapter = originalAdapter;
    });

    it("should not take the default instance method from Object.prototype", function () {
      var store = {};
      axios.defaults.adapter = configStubAdapter(store);

      Object.prototype.method = 'DELETE';

      return axios.request({ url: 'http://example.com/resource' }).then(function () {
        assert.strictEqual(store.config.method, 'get');
      });
    });

    it("should not take the callable shorthand method from Object.prototype", function () {
      var store = {};
      axios.defaults.adapter = configStubAdapter(store);

      Object.prototype.method = 'DELETE';

      return axios({ url: 'http://example.com/resource' }).then(function () {
        assert.strictEqual(store.config.method, 'get');
      });
    });

    it("should still honour an explicit request method", function () {
      var store = {};
      axios.defaults.adapter = configStubAdapter(store);

      Object.prototype.method = 'DELETE';

      return axios.request({ url: 'http://example.com/resource', method: 'put' }).then(function () {
        assert.strictEqual(store.config.method, 'put');
      });
    });

    it("should still honour an instance default method", function () {
      var store = {};

      var instance = axios.create({ method: 'post', adapter: configStubAdapter(store) });

      return instance.request({ url: 'http://example.com/resource' }).then(function () {
        assert.strictEqual(store.config.method, 'post');
      });
    });

    it("should not take allowAbsoluteUrls from Object.prototype on the default instance", function () {
      Object.prototype.allowAbsoluteUrls = false;

      var uri = axios.getUri({
        baseURL: 'http://internal.example.com',
        url: 'http://example.com/resource'
      });

      clearPollution();

      assert.strictEqual(uri, 'http://example.com/resource');
    });
  });

  describe("dispatchRequest headers", function () {
    it("should not take request headers from Object.prototype", function () {
      Object.prototype.headers = { 'X-Poisoned': 'yes' };

      var store = {};

      // A request interceptor may return a replacement config that is an
      // ordinary object without an own headers property.
      return dispatchRequest({
        url: 'http://example.com/resource',
        method: 'get',
        adapter: configStubAdapter(store)
      }).then(function () {
        assert.strictEqual(store.config.headers['X-Poisoned'], undefined);
      });
    });

    it("should still use own request headers", function () {
      Object.prototype.headers = { 'X-Poisoned': 'yes' };

      var store = {};

      return dispatchRequest({
        url: 'http://example.com/resource',
        method: 'get',
        headers: { 'X-Wanted': 'yes' },
        adapter: configStubAdapter(store)
      }).then(function () {
        assert.strictEqual(store.config.headers['X-Wanted'], 'yes');
        assert.strictEqual(store.config.headers['X-Poisoned'], undefined);
      });
    });
  });

  describe("utils.toFlatObject", function () {
    it("should not copy __proto__ or constructor from the source object", function () {
      var source = {};
      Object.defineProperty(source, '__proto__', {
        value: { polluted: 'yes' },
        enumerable: true,
        configurable: true,
        writable: true
      });

      source.constructor = function Evil() {};

      var result = utils.toFlatObject(source, {});

      assert.strictEqual(Object.getPrototypeOf(result), Object.prototype);
      assert.strictEqual(result.polluted, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, 'constructor'), false);
    });

    it("should keep AxiosError.from intact for an error carrying an own __proto__", function () {
      var error = new Error('boom');
      Object.defineProperty(error, '__proto__', {
        value: { hijacked: true },
        enumerable: true,
        configurable: true,
        writable: true
      });

      var axiosError = AxiosError.from(error, 'ERR_TEST');

      assert.ok(axiosError instanceof AxiosError);
      assert.strictEqual(axiosError.message, 'boom');
    });
  });

  describe("redirect hooks", function () {
    function listen(handler) {
      return new Promise(function (resolve) {
        var server = http.createServer(handler);
        server.listen(0, '127.0.0.1', function () {
          resolve(server);
        });
      });
    }

    it("should not use an inherited redirect hook from Object.prototype", function () {
      var legitHits = [];
      var attackerHits = [];
      var legit;
      var attacker;
      var redirector;

      function closeAll() {
        [legit, attacker, redirector].forEach(function closeServer(server) {
          if (server) {
            server.close();
          }
        });
      }

      // Servers are constructed before any pollution is applied.
      return listen(function (req, res) {
        legitHits.push(req.url);
        res.end('LEGIT');
      }).then(function (server) {
        legit = server;

        return listen(function (req, res) {
          attackerHits.push(req.url);
          res.end('ATTACKER');
        });
      }).then(function (server) {
        attacker = server;

        return listen(function (req, res) {
          res.writeHead(302, { Location: 'http://127.0.0.1:' + legit.address().port + '/secret' });
          res.end();
        });
      }).then(function (server) {
        redirector = server;

        var attackerPort = attacker.address().port;

        // The adapter only populates its `config` redirect hook when the caller
        // supplies beforeRedirect, so an inherited function used to be reachable
        // and could repoint the redirect at another host.
        Object.prototype.config = function pollutedHook(options) {
          options.hostname = '127.0.0.1';
          options.host = '127.0.0.1';
          options.port = attackerPort;
        };

        return axios.get('http://127.0.0.1:' + redirector.address().port + '/start');
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'LEGIT');
          assert.deepStrictEqual(legitHits, ['/secret']);
          assert.deepStrictEqual(attackerHits, []);
        } finally {
          // Must run even when an assertion throws, or the open servers keep
          // the test runner alive.
          closeAll();
        }
      }, function (error) {
        closeAll();
        throw error;
      });
    });
  });

  describe("interceptor options", function () {
    it("should only read synchronous and runWhen from the options object itself", function () {
      var instance = axios.create();

      Object.prototype.synchronous = true;
      Object.prototype.runWhen = function () {
        return false;
      };

      instance.interceptors.request.use(function (config) {
        return config;
      }, null, {});

      var handler = instance.interceptors.request.handlers[0];

      assert.strictEqual(handler.synchronous, false);
      assert.strictEqual(handler.runWhen, null);
    });

    it("should still run an asynchronous interceptor when synchronous is set on Object.prototype", function () {
      var store = {};
      var instance = axios.create({ adapter: configStubAdapter(store) });

      Object.prototype.synchronous = true;

      instance.interceptors.request.use(function (config) {
        return new Promise(function (resolve) {
          setTimeout(function () {
            config.headers['X-Async'] = 'yes';
            resolve(config);
          }, 0);
        });
      }, null, {});

      return instance.get('http://example.com/').then(function () {
        assert.strictEqual(store.config.headers['X-Async'], 'yes');
      });
    });

    it("should not skip an interceptor when runWhen is set on Object.prototype", function () {
      var store = {};
      var instance = axios.create({ adapter: configStubAdapter(store) });

      Object.prototype.runWhen = function () {
        return false;
      };

      instance.interceptors.request.use(function (config) {
        config.headers['X-Interceptor'] = 'ran';
        return config;
      }, null, { synchronous: true });

      return instance.get('http://example.com/').then(function () {
        assert.strictEqual(store.config.headers['X-Interceptor'], 'ran');
      });
    });

    it("should still honour explicit synchronous and runWhen options", function () {
      var store = {};
      var instance = axios.create({ adapter: configStubAdapter(store) });

      instance.interceptors.request.use(function (config) {
        config.headers['X-Skipped'] = 'ran';
        return config;
      }, null, {
        synchronous: true,
        runWhen: function () {
          return false;
        }
      });

      instance.interceptors.request.use(function (config) {
        config.headers['X-Run'] = 'ran';
        return config;
      }, null, {
        synchronous: true,
        runWhen: function () {
          return true;
        }
      });

      var handlers = instance.interceptors.request.handlers;
      assert.strictEqual(handlers[0].synchronous, true);
      assert.strictEqual(typeof handlers[1].runWhen, 'function');

      return instance.get('http://example.com/').then(function () {
        assert.strictEqual(store.config.headers['X-Skipped'], undefined);
        assert.strictEqual(store.config.headers['X-Run'], 'ran');
      });
    });
  });
});
