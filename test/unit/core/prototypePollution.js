"use strict";

var assert = require('assert');
var utils = require('../../../lib/utils');
var mergeConfig = require('../../../lib/core/mergeConfig');
var defaults = require('../../../lib/defaults');
var validator = require('../../../lib/helpers/validator');

describe("Prototype Pollution Protection", function () {
  afterEach(function () {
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
  });

  describe("utils.merge", function () {
    it("should filter __proto__ key at top level", function () {
      const result = utils.merge(
        {},
        { __proto__: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key at top level", function () {
      const result = utils.merge(
        {},
        { constructor: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key at top level", function () {
      const result = utils.merge(
        {},
        { prototype: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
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
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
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
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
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
      assert.strictEqual(result.headers.hasOwnProperty("prototype"), false);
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
        result.level1.level2.hasOwnProperty("__proto__"),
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
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should handle nested JSON.parse payloads safely", function () {
      const malicious = JSON.parse(
        '{"headers": {"constructor": {"prototype": {"polluted": "yes"}}}}',
      );
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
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
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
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
      assert.strictEqual(result.customProp.hasOwnProperty("__proto__"), false);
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
  });
});
