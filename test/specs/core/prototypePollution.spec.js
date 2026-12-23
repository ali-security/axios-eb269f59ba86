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
  });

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
