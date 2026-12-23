"use strict";

var assert = require("assert");
var buildURL = require("../../../lib/helpers/buildURL");

describe("helpers::buildURL", function () {
  afterEach(function () {
    delete Object.prototype.encode;
    delete Object.prototype.serialize;
  });

  it("should ignore inherited params serializer options", function () {
    Object.defineProperty(Object.prototype, "encode", {
      value: function () {
        return "polluted";
      },
      configurable: true,
    });
    Object.defineProperty(Object.prototype, "serialize", {
      value: function () {
        return "polluted=1";
      },
      configurable: true,
    });

    assert.strictEqual(buildURL("/foo", { a: "b c" }, {}), "/foo?a=b+c");
  });

  it("should not read an inherited serialize off a params serializer function", function () {
    Object.defineProperty(Object.prototype, "serialize", {
      value: function () {
        return "polluted=1";
      },
      configurable: true,
    });

    var serialized = buildURL("/foo", { a: "b c" }, function serialize(params) {
      return "safe=" + params.a;
    });

    assert.strictEqual(serialized, "/foo?safe=b c");
  });

  it("should use own params serializer options without inherited ones", function () {
    Object.defineProperty(Object.prototype, "serialize", {
      value: function () {
        return "polluted=1";
      },
      configurable: true,
    });

    assert.strictEqual(buildURL("/foo", { a: "b c" }, {
      encode: function (value) {
        return String(value).toUpperCase();
      }
    }), "/foo?A=B C");

    assert.strictEqual(buildURL("/foo", { a: "b c" }, {
      serialize: function (params) {
        return "own=" + params.a;
      }
    }), "/foo?own=b c");
  });
});
