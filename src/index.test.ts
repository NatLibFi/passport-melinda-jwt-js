import {test} from 'node:test';
import assert from 'node:assert/strict';
import jsonwebtoken from 'jsonwebtoken';
import {cookieExtractor, generateJwtToken, verify} from './index.ts';

const options = {secretOrPrivateKey: ['test', 'secret'].join('-'), issuer: 'test-issuer', audience: 'test-audience'};

test('generateJwtToken signs a token that jsonwebtoken verifies', () => {
  const token = generateJwtToken({id: 'tester', authorization: ['FENNI']}, options);
  const decoded = jsonwebtoken.verify(token, options.secretOrPrivateKey, {issuer: options.issuer, audience: options.audience, algorithms: ['HS512']});

  assert.equal(typeof decoded, 'object');
  assert.equal((decoded as {id: string}).id, 'tester');
});

test('generateJwtToken without a secret throws', () => {
  assert.throws(() => generateJwtToken({id: 'tester'}, {}), /Set secret or private key/u);
});

test('verify accepts a payload with id and rejects one without', () => {
  verify({id: 'tester'}, (err, user) => {
    assert.equal(err, null);
    assert.deepEqual(user, {id: 'tester'});
  });
  verify({}, (err, user) => {
    assert.ok(err instanceof Error);
    assert.equal(user, false);
  });
});

test('cookieExtractor reads the melinda cookie', () => {
  assert.equal(cookieExtractor({cookies: {melinda: 'abc'}}), 'abc');
  assert.equal(cookieExtractor({cookies: {}}), null);
  assert.equal(cookieExtractor(null), null);
});
