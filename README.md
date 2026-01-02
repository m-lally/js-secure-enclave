# Advanced Usage Guide

## Design Patterns for Enclave Applications

### Pattern 1: Attestation-Gated Operations

Only allow operations after successful attestation:

```javascript
class SecureService {
  constructor() {
    this.enclave = null;
    this.attested = false;
  }

  async initialize(trustedMeasurements) {
    this.enclave = new SecureEnclave({ 
      enclaveCode: 'secure-service-v1.0.0' 
    });
    await this.enclave.initialize();

    const verifier = new AttestationVerifier(trustedMeasurements);
    const sessionId = crypto.randomUUID();
    const nonce = verifier.createChallenge(sessionId);

    const attestation = await this.enclave.generateQuote(nonce);
    this.attested = verifier.verifyAttestation(sessionId, attestation);

    if (!this.attested) {
      throw new Error('Attestation failed');
    }
  }

  async processSecret(data) {
    if (!this.attested) {
      throw new Error('Service not attested');
    }

    return this.enclave.secureCompute(async (input) => {
      // Protected processing
      return await sensitiveOperation(input);
    }, data);
  }
}
```

### Pattern 2: Enclave Migration with State Transfer

Safely migrate between enclave versions:

```javascript
async function migrateEnclaveVersion(oldVersion, newVersion) {
  // Initialize old enclave
  const oldEnclave = new SecureEnclave({ enclaveCode: oldVersion });
  await oldEnclave.initialize();
  const oldMeasurement = oldEnclave.measurement;

  // Initialize new enclave  
  const newEnclave = new SecureEnclave({ enclaveCode: newVersion });
  await newEnclave.initialize();
  const newMeasurement = newEnclave.measurement;

  // List all sealed keys from old enclave
  const keys = await oldEnclave.redisClient.keys(
    `enclave:sealed:${oldEnclave.id}:*`
  );

  // Re-seal each key with new enclave, allowing both versions
  for (const key of keys) {
    const shortKey = key.split(':').pop();
    
    // Unseal with old enclave
    const data = await oldEnclave.unseal(shortKey);
    
    // Re-seal with new enclave, allowing future migrations
    await newEnclave.seal(shortKey, data, {
      sameMeasurement: false,
      allowedMeasurements: [newMeasurement, futureVersion1, futureVersion2]
    });
    
    console.log(`Migrated: ${shortKey}`);
  }

  await oldEnclave.destroy();
  return newEnclave;
}
```

### Pattern 3: Enclave Chain of Trust

Build hierarchical trust relationships:

```javascript
class EnclaveChain {
  constructor() {
    this.root = null;
    this.children = [];
  }

  async createRoot(code) {
    this.root = new SecureEnclave({ enclaveCode: code });
    await this.root.initialize();

    // Root seals its own measurement as trust anchor
    await this.root.seal('trust-anchor', {
      measurement: this.root.measurement,
      timestamp: Date.now(),
      authorizedChildren: []
    });

    return this.root.measurement;
  }

  async addChild(code, parentMeasurement) {
    const child = new SecureEnclave({ enclaveCode: code });
    await child.initialize();

    // Child must attest to parent
    const nonce = crypto.randomBytes(32).toString('hex');
    const attestation = await child.generateQuote(nonce, {
      parentMeasurement,
      role: 'worker'
    });

    // Verify child attestation
    const verifier = new AttestationVerifier([parentMeasurement]);
    verifier.sessions.set('child', { nonce, timestamp: Date.now() });
    
    if (!verifier.verifyAttestation('child', attestation)) {
      throw new Error('Child attestation failed');
    }

    // Update root's authorized children
    const trustAnchor = await this.root.unseal('trust-anchor');
    trustAnchor.authorizedChildren.push(child.measurement);
    await this.root.seal('trust-anchor', trustAnchor);

    this.children.push(child);
    return child;
  }

  async verifyChain() {
    const trustAnchor = await this.root.unseal('trust-anchor');
    
    for (const child of this.children) {
      if (!trustAnchor.authorizedChildren.includes(child.measurement)) {
        return false;
      }
    }
    
    return true;
  }
}
```

### Pattern 4: Distributed Enclave Computation

Coordinate multiple enclaves for secure aggregation:

```javascript
class DistributedEnclaveCompute {
  constructor(numEnclaves) {
    this.enclaves = [];
    this.coordinator = null;
    this.numEnclaves = numEnclaves;
  }

  async initialize(commonCode) {
    // Create coordinator
    this.coordinator = new SecureEnclave({ 
      enclaveCode: `${commonCode}-coordinator` 
    });
    await this.coordinator.initialize();

    // Create worker enclaves
    for (let i = 0; i < this.numEnclaves; i++) {
      const worker = new SecureEnclave({ 
        enclaveCode: `${commonCode}-worker` 
      });
      await worker.initialize();
      this.enclaves.push(worker);
    }
  }

  async distributeComputation(data, computeFn) {
    // Split data across enclaves
    const chunkSize = Math.ceil(data.length / this.numEnclaves);
    const chunks = [];
    
    for (let i = 0; i < this.numEnclaves; i++) {
      chunks.push(data.slice(i * chunkSize, (i + 1) * chunkSize));
    }

    // Each enclave computes on its chunk
    const promises = this.enclaves.map((enclave, i) => 
      enclave.secureCompute(computeFn, chunks[i])
    );

    const results = await Promise.all(promises);

    // Coordinator aggregates results
    return this.coordinator.secureCompute(async (partialResults) => {
      // Aggregate logic (e.g., sum, average, etc.)
      return partialResults.reduce((acc, val) => acc + val, 0);
    }, results);
  }

  async destroy() {
    await this.coordinator.destroy();
    for (const enclave of this.enclaves) {
      await enclave.destroy();
    }
  }
}

// Usage
const compute = new DistributedEnclaveCompute(4);
await compute.initialize('ml-training-v1');

const largeDataset = [...Array(10000)].map(() => Math.random());
const sum = await compute.distributeComputation(
  largeDataset,
  (chunk) => chunk.reduce((a, b) => a + b, 0)
);

console.log('Distributed sum:', sum);
await compute.destroy();
```

### Pattern 5: Enclave-Based Key Management System

Implement a key escrow service:

```javascript
class SecureKeyVault {
  constructor() {
    this.enclave = null;
    this.initialized = false;
  }

  async initialize() {
    this.enclave = new SecureEnclave({ 
      enclaveCode: 'key-vault-v1.0.0' 
    });
    await this.enclave.initialize();

    // Generate master key if not exists
    try {
      await this.enclave.unseal('master-key');
    } catch (error) {
      // First time: generate and seal master key
      const masterKey = crypto.randomBytes(32);
      await this.enclave.seal('master-key', masterKey.toString('hex'), {
        sameMeasurement: true
      });
    }

    this.initialized = true;
  }

  async storeKey(keyId, keyMaterial, metadata = {}) {
    if (!this.initialized) throw new Error('Not initialized');

    const keyEntry = {
      keyMaterial,
      metadata: {
        createdAt: Date.now(),
        algorithm: 'AES-256-GCM',
        ...metadata
      },
      version: 1
    };

    // Encrypt key with master key
    const encrypted = await this.enclave.secureCompute(async (entry) => {
      const masterKey = await this.enclave.unseal('master-key');
      const iv = crypto.randomBytes(16);
      const cipher = crypto.createCipheriv(
        'aes-256-gcm', 
        Buffer.from(masterKey, 'hex'),
        iv
      );

      let encrypted = cipher.update(JSON.stringify(entry), 'utf8', 'hex');
      encrypted += cipher.final('hex');
      const authTag = cipher.getAuthTag();

      return {
        encrypted,
        iv: iv.toString('hex'),
        authTag: authTag.toString('hex')
      };
    }, keyEntry);

    // Seal encrypted key
    await this.enclave.seal(`key:${keyId}`, encrypted);
    return keyId;
  }

  async retrieveKey(keyId) {
    if (!this.initialized) throw new Error('Not initialized');

    return this.enclave.secureCompute(async (id) => {
      // Unseal encrypted key
      const encrypted = await this.enclave.unseal(`key:${id}`);
      const masterKey = await this.enclave.unseal('master-key');

      // Decrypt
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        Buffer.from(masterKey, 'hex'),
        Buffer.from(encrypted.iv, 'hex')
      );
      decipher.setAuthTag(Buffer.from(encrypted.authTag, 'hex'));

      let decrypted = decipher.update(encrypted.encrypted, 'hex', 'utf8');
      decrypted += decipher.final('utf8');

      return JSON.parse(decrypted);
    }, keyId);
  }

  async rotateKey(keyId, newKeyMaterial) {
    const existing = await this.retrieveKey(keyId);
    existing.metadata.rotatedAt = Date.now();
    existing.metadata.previousVersion = existing.version;
    existing.version += 1;
    existing.keyMaterial = newKeyMaterial;

    await this.storeKey(keyId, existing.keyMaterial, existing.metadata);
  }

  async destroy() {
    if (this.enclave) {
      await this.enclave.destroy();
    }
  }
}
```

## Performance Optimization

### Batch Operations

```javascript
class EnclaveOperationBatcher {
  constructor(enclave, batchSize = 100) {
    this.enclave = enclave;
    this.batchSize = batchSize;
    this.pending = [];
  }

  async batchSeal(key, data) {
    this.pending.push({ operation: 'seal', key, data });
    
    if (this.pending.length >= this.batchSize) {
      return this.flush();
    }
  }

  async flush() {
    if (this.pending.length === 0) return;

    const operations = this.pending.splice(0);
    
    // Single Redis pipeline for all operations
    const pipeline = this.enclave.redisClient.multi();
    
    for (const op of operations) {
      if (op.operation === 'seal') {
        // Prepare sealed data
        const sealed = await this.prepareSealedData(op.key, op.data);
        const storageKey = `enclave:sealed:${this.enclave.id}:${op.key}`;
        pipeline.set(storageKey, JSON.stringify(sealed));
      }
    }

    await pipeline.exec();
  }

  async prepareSealedData(key, data) {
    // Encrypt locally, then batch the Redis writes
    const sealedData = {
      data,
      measurement: this.enclave.measurement,
      timestamp: Date.now()
    };

    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(
      'aes-256-gcm', 
      this.enclave.sealKey, 
      iv
    );
    
    let encrypted = cipher.update(JSON.stringify(sealedData), 'utf8', 'hex');
    encrypted += cipher.final('hex');
    const authTag = cipher.getAuthTag();

    return {
      encrypted,
      iv: iv.toString('hex'),
      authTag: authTag.toString('hex'),
      version: 1
    };
  }
}
```

## Error Handling Best Practices

```javascript
class RobustEnclaveService {
  constructor(config) {
    this.config = config;
    this.enclave = null;
    this.retryAttempts = 3;
    this.retryDelay = 1000;
  }

  async initializeWithRetry() {
    for (let attempt = 1; attempt <= this.retryAttempts; attempt++) {
      try {
        this.enclave = new SecureEnclave(this.config);
        await this.enclave.initialize();
        return true;
      } catch (error) {
        console.error(`Initialization attempt ${attempt} failed:`, error.message);
        
        if (attempt === this.retryAttempts) {
          throw new Error(`Failed to initialize after ${this.retryAttempts} attempts`);
        }
        
        await new Promise(resolve => 
          setTimeout(resolve, this.retryDelay * attempt)
        );
      }
    }
  }

  async safeOperation(operation, ...args) {
    if (!this.enclave || this.enclave.state !== 'ready') {
      throw new EnclaveError('Enclave not ready for operations');
    }

    try {
      return await operation.apply(this.enclave, args);
    } catch (error) {
      if (error instanceof EnclaveError) {
        // Log and potentially recover
        console.error('Enclave operation failed:', error.message);
        
        if (error.message.includes('Measurement mismatch')) {
          // Handle policy violations
          throw new Error('Security policy violation detected');
        }
        
        if (error.message.includes('not found')) {
          // Handle missing data
          return null;
        }
      }
      
      throw error;
    }
  }

  async healthCheck() {
    if (!this.enclave) return { healthy: false, reason: 'Not initialized' };
    
    if (this.enclave.state !== 'ready') {
      return { healthy: false, reason: `Invalid state: ${this.enclave.state}` };
    }

    try {
      // Test seal/unseal cycle
      const testKey = 'health-check-' + Date.now();
      await this.enclave.seal(testKey, { test: true });
      const result = await this.enclave.unseal(testKey);
      
      return { 
        healthy: result.test === true,
        measurement: this.enclave.measurement
      };
    } catch (error) {
      return { healthy: false, reason: error.message };
    }
  }
}
```

## Testing Strategies

### Mock Attestation for Unit Tests

```javascript
class MockAttestationVerifier {
  constructor(alwaysVerify = true) {
    this.alwaysVerify = alwaysVerify;
    this.sessions = new Map();
  }

  createChallenge(sessionId) {
    const nonce = 'mock-nonce-' + Date.now();
    this.sessions.set(sessionId, { nonce, verified: false });
    return nonce;
  }

  verifyAttestation(sessionId, attestation) {
    const session = this.sessions.get(sessionId);
    if (session && this.alwaysVerify) {
      session.verified = true;
      return true;
    }
    return false;
  }

  isVerified(sessionId) {
    return this.sessions.get(sessionId)?.verified || false;
  }
}

// Use in tests
describe('Enclave Service', () => {
  it('should handle attestation flow', async () => {
    const verifier = new MockAttestationVerifier(true);
    const service = new SecureService();
    
    await service.initialize(['any-measurement'], verifier);
    expect(service.attested).toBe(true);
  });
});
```

## Monitoring and Observability

```javascript
class ObservableEnclave extends SecureEnclave {
  constructor(config, metrics) {
    super(config);
    this.metrics = metrics;
  }

  async seal(key, data, policy) {
    const start = Date.now();
    try {
      const result = await super.seal(key, data, policy);
      this.metrics.recordOperation('seal', Date.now() - start, 'success');
      return result;
    } catch (error) {
      this.metrics.recordOperation('seal', Date.now() - start, 'failure');
      throw error;
    }
  }

  async unseal(key) {
    const start = Date.now();
    try {
      const result = await super.unseal(key);
      this.metrics.recordOperation('unseal', Date.now() - start, 'success');
      return result;
    } catch (error) {
      this.metrics.recordOperation('unseal', Date.now() - start, 'failure');
      throw error;
    }
  }

  getMetrics() {
    return {
      enclaveId: this.id,
      measurement: this.measurement,
      state: this.state,
      ...this.metrics.getStats()
    };
  }
}
```

## Production Deployment Checklist

When transitioning from this simulator to real enclaves:

- [ ] Choose enclave platform (SGX, TrustZone, SEV, Nitro)
- [ ] Rewrite performance-critical paths in C/C++/Rust
- [ ] Implement proper ocall/ecall boundaries
- [ ] Set up attestation infrastructure (DCAP, EPID)
- [ ] Configure sealed storage with platform-specific APIs
- [ ] Implement side-channel mitigations
- [ ] Set up secure boot and measured boot
- [ ] Configure memory encryption
- [ ] Test against hardware vulnerabilities (LVI, Spectre variants)
- [ ] Establish key management and provisioning
- [ ] Set up monitoring and incident response
- [ ] Perform security audit and penetration testing

This simulator helps you develop and test application logic, but production deployment requires significant additional security work.