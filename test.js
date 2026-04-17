const sec = require("./main");

// 1. XSS Test
console.log("XSS Test:");
console.log(sec.sanitizeInput("<script>alert('hack')</script>"));
console.log("\n");

// 2. Password Test
console.log("Password Test:");
console.log(sec.validatePasswordStrength("Weak123"));
console.log("\n");

// 3. JWT Test
(async () => {
  console.log("JWT Test:");
  const token = await sec.generateToken("user1");
  console.log("Token:", token);

  const result = await sec.verifyToken(token);
  console.log("Verification:", result);
  console.log("\n");

  // 4. Rate Limiter
  console.log("Rate Limiter Test:");
  const limiter = sec.createRateLimiter(2, 5000);
  console.log(limiter("client1"));
  console.log(limiter("client1"));
  console.log(limiter("client1")); // should block
  console.log("\n");

  // 5. CSRF Test
  console.log("CSRF Test:");
  const csrf = sec.generateCSRFToken("session1");
  console.log("Generated:", csrf);
  console.log("Validation:", sec.validateCSRFToken("session1", csrf));
})();