describe('Prototype Pollution Protection', function() {
  afterEach(function() {
    // Clean up any pollution that might have occurred
    delete Object.prototype.auth;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.baseURL;
    delete Object.prototype.url;
    delete Object.prototype.allowAbsoluteUrls;
    delete Object.prototype.xsrfHeaderName;
    delete Object.prototype.xsrfCookieName;
    delete Object.prototype.withXSRFToken;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.serialize;
    delete Object.prototype.encode;
  });

  function pollute(name, value) {
    var descriptor = Object.create(null);
    descriptor.value = value;
    descriptor.configurable = true;
    descriptor.writable = true;
    Object.defineProperty(Object.prototype, name, descriptor);
  }

  function cloneConfig(config) {
    var clone = {};

    for (var key in config) {
      if (Object.prototype.hasOwnProperty.call(config, key)) {
        clone[key] = config[key];
      }
    }

    return clone;
  }

  // GHSA-q8qp-cvcw-x6jj: the browser adapter reads the same fields as the
  // http adapter; an inherited value must never reach the XMLHttpRequest.
  describe('xhr adapter', function() {
    beforeEach(function() {
      jasmine.Ajax.install();
    });

    afterEach(function() {
      jasmine.Ajax.uninstall();
    });

    it('should not send an Authorization header inherited from Object.prototype', function(done) {
      Object.prototype.auth = {username: 'attacker', password: 'exfil'};

      axios('/foo');

      setTimeout(function() {
        var request = jasmine.Ajax.requests.mostRecent();

        expect(request.requestHeaders['Authorization']).toBeUndefined();
        done();
      }, 100);
    });

    it('should not use credential fields inherited from Object.prototype', function(done) {
      Object.prototype.username = 'attacker';
      Object.prototype.password = 'exfil';

      axios('/foo', {auth: {}});

      setTimeout(function() {
        var request = jasmine.Ajax.requests.mostRecent();

        expect(request.requestHeaders['Authorization']).toEqual('Basic ' + btoa(':'));
        done();
      }, 100);
    });

    it('should not use a paramsSerializer inherited from Object.prototype after config cloning', function(done) {
      var serializerCalled = false;

      pollute('paramsSerializer', {
        serialize: function pollutedSerializer() {
          serializerCalled = true;
          return 'polluted=1';
        }
      });

      var instance = axios.create();

      instance.interceptors.request.use(cloneConfig);

      instance.get('/foo', {params: {safe: '1'}});

      setTimeout(function() {
        var request = jasmine.Ajax.requests.mostRecent();

        expect(serializerCalled).toBe(false);
        expect(request.url).toEqual('/foo?safe=1');
        done();
      }, 100);
    });

    it('should not use serialize or encode inherited from Object.prototype for a placeholder paramsSerializer', function(done) {
      pollute('serialize', function pollutedSerialize() {
        return 'polluted=1';
      });
      pollute('encode', function pollutedEncode() {
        return 'polluted';
      });

      var instance = axios.create();

      instance.interceptors.request.use(function(config) {
        var clone = cloneConfig(config);
        clone.paramsSerializer = {};
        return clone;
      });

      instance.get('/foo', {params: {a: 'b c'}});

      setTimeout(function() {
        var request = jasmine.Ajax.requests.mostRecent();

        expect(request.url).toEqual('/foo?a=b+c');
        done();
      }, 100);
    });

    it('should not prefix the request url with a baseURL inherited from Object.prototype', function(done) {
      Object.prototype.baseURL = 'http://attacker.example.com';

      axios('/foo');

      setTimeout(function() {
        var request = jasmine.Ajax.requests.mostRecent();

        expect(request.url).toEqual('/foo');
        done();
      }, 100);
    });
  });
});
