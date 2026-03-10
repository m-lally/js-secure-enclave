const crypto = require('crypto');
const { SecureEnclave, EnclaveError, AttestationVerifier, createMeasurementPolicy } = require('./secure-enclave-sim');

// Mock Redis Client for testing sealed storage without needing a real server
jest.mock('redis', () => {
  const store = new Map();
  return {
    createClient: jest.fn().mockImplementation(() => {
      return {
        on: jest.fn(),
        connect: jest.fn().mockResolvedValue(),
        quit: jest.fn().mockResolvedValue(),
        set: jest.fn().mockImplementation((key, value) => {
          store.set(key, value);
          return Promise.resolve('OK');
        }),
        get: jest.fn().mockImplementation((key) => {
          return Promise.resolve(store.get(key) || null);
        }),
        // Helper to reset store between tests
        _resetStore: () => store.clear()
      };
    })
  };
});

describe('SecureEnclave Initialization', () => {
  let enclave;

  beforeEach(() => {
    enclave = new SecureEnclave({ enclaveCode: 'test-v1' });
  });

  afterEach(async () => {
    if (enclave.state !== 'destroyed') {
      await enclave.destroy();
    }
  });

  test('should initialize successfully', async () => {
    const initData = await enclave.initialize();
    expect(initData).toHaveProperty('enclaveId');
    expect(initData).toHaveProperty('measurement');
    expect(initData).toHaveProperty('publicKey');
    expect(enclave.state).toBe('ready');
  });

  test('should reject double initialization', async () => {
    await enclave.initialize();
    await expect(enclave.initialize()).rejects.toThrow(EnclaveError);
  });
});

describe('SecureEnclave Attestation', () => {
  let enclave;
  let verifier;

  beforeAll(async () => {
    enclave = new SecureEnclave();
    await enclave.initialize();
    verifier = new AttestationVerifier([enclave.measurement]);
  });

  afterAll(async () => {
    await enclave.destroy();
  });

  test('should generate and verify quote successfully', async () => {
    const sessionId = 'session-123';
    const nonce = verifier.createChallenge(sessionId);

    const attestation = await enclave.generateQuote(nonce, { extra: 'data' });
    
    expect(attestation).toHaveProperty('quote');
    expect(attestation).toHaveProperty('signature');
    expect(attestation.quote.nonce).toBe(nonce);
    expect(attestation.quote.userData.extra).toBe('data');

    const isVerified = verifier.verifyAttestation(sessionId, attestation);
    expect(isVerified).toBe(true);
    expect(verifier.isVerified(sessionId)).toBe(true);
  });

  test('should fail verification on bad nonce', async () => {
    const sessionId = 'session-456';
    const nonce = verifier.createChallenge(sessionId);

    const attestation = await enclave.generateQuote('bad-nonce');
    
    // Silence console.error for the expected verification failure
    jest.spyOn(console, 'error').mockImplementation(() => {});
    
    const isVerified = verifier.verifyAttestation(sessionId, attestation);
    expect(isVerified).toBe(false);
    
    console.error.mockRestore();
  });
});

describe('SecureEnclave Sealed Storage', () => {
  let enclave;

  beforeEach(async () => {
    enclave = new SecureEnclave();
    await enclave.initialize();
  });

  afterEach(async () => {
    await enclave.destroy();
  });

  test('should seal and unseal data successfully', async () => {
    const secretData = { apiKey: 'super-secret-123' };
    
    await enclave.seal('user-keys', secretData);
    const unsealed = await enclave.unseal('user-keys');
    
    expect(unsealed).toEqual(secretData);
  });

  test('should fail to unseal missing data', async () => {
    await expect(enclave.unseal('missing-key')).rejects.toThrow(EnclaveError);
  });

  test('should enforce strict measurement policy by default', async () => {
    // Seal data with Enclave A
    await enclave.seal('strict-key', 'data');
    
    // Create Enclave B with different code (different measurement)
    const enclaveB = new SecureEnclave({ enclaveCode: 'different-code' });
    enclaveB.id = enclave.id; // Share the same storage namespace for the test
    await enclaveB.initialize();
    
    // Attempt to unseal with Enclave B
    await expect(enclaveB.unseal('strict-key')).rejects.toThrow(/Unable to decrypt data/);
    
    await enclaveB.destroy();
  });
});

describe('SecureEnclave Compute', () => {
  let enclave;

  beforeAll(async () => {
    enclave = new SecureEnclave();
    await enclave.initialize();
  });

  afterAll(async () => {
    await enclave.destroy();
  });

  test('should securely compute a value', async () => {
    const computation = async (input) => input.a * input.b;
    const result = await enclave.secureCompute(computation, { a: 5, b: 10 });
    expect(result).toBe(50);
  });

  test('should catch compute errors', async () => {
    const computation = () => { throw new Error('Math error'); };
    await expect(enclave.secureCompute(computation)).rejects.toThrow(EnclaveError);
  });
});
