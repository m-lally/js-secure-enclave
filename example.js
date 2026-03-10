const { SecureEnclave, AttestationVerifier } = require('./secure-enclave-sim');

async function runDemo() {
  console.log('--- Starting Secure Enclave Node.js Demo ---');
  
  // 1. Initialize Enclave
  const enclave = new SecureEnclave({ enclaveCode: 'demo-enclave-v1' });
  await enclave.initialize();
  
  // 2. Attestation
  console.log('\n--- Remote Attestation ---');
  const verifier = new AttestationVerifier([enclave.measurement]);
  const sessionId = 'session-' + Date.now();
  const nonce = verifier.createChallenge(sessionId);
  console.log(`[Host] Challenging enclave with nonce: ${nonce}`);
  
  const attestation = await enclave.generateQuote(nonce);
  const isValid = verifier.verifyAttestation(sessionId, attestation);
  console.log(`[Host] Quote verified: ${isValid}`);
  
  // 3. Sealed Storage
  console.log('\n--- Sealed Storage ---');
  const secretKey = 'db-credentials';
  const secretData = { user: 'admin', pass: 'super-secret-123' };
  
  console.log(`[Host] Sealing data...`);
  await enclave.seal(secretKey, secretData);
  
  console.log(`[Host] Unsealing data...`);
  const unsealed = await enclave.unseal(secretKey);
  console.log(`[Host] Recovered data:`, unsealed);
  
  // 4. Secure Compute
  console.log('\n--- Secure Computation ---');
  const piiData = { name: "Alice", ssn: "000-00-0000" };
  console.log(`[Host] Passing PII for secure redaction...`);
  
  const redacted = await enclave.secureCompute((data) => {
    // This code simulates running in protected memory
    return { name: data.name, ssn: "***-**-****" };
  }, piiData);
  
  console.log(`[Host] Received redacted output:`, redacted);
  
  // Cleanup
  console.log('\n--- Cleaning up ---');
  await enclave.destroy();
  process.exit(0);
}

runDemo().catch(console.error);
