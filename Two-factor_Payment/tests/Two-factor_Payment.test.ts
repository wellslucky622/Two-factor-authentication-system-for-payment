import { describe, it, expect, beforeEach } from 'vitest'
import { Cl } from '@stacks/transactions'

const accounts = simnet.getAccounts()
const deployer = accounts.get('deployer')!
const alice = accounts.get('wallet_1')!
const bob = accounts.get('wallet_2')!

const contractName = 'two-factor-payment'

describe('Two-Factor Authentication Payment Contract', () => {
  beforeEach(() => {
    // Initialize contract before each test
    const initResult = simnet.callPublicFn(
      contractName,
      'initialize-contract',
      [],
      deployer
    )
    expect(initResult.result).toBeOk(Cl.bool(true))
  })

  describe('Contract Initialization', () => {
    it('should initialize contract successfully', () => {
      const isInitialized = simnet.callReadOnlyFn(
        contractName,
        'is-contract-initialized',
        [],
        deployer
      )
      expect(isInitialized.result).toBe(Cl.bool(true))
    })

    it('should prevent double initialization', () => {
      const doubleInit = simnet.callPublicFn(
        contractName,
        'initialize-contract',
        [],
        deployer
      )
      expect(doubleInit.result).toBeErr(Cl.uint(103)) // ERR-ALREADY-USED
    })

    it('should only allow owner to initialize', () => {
      // Reset by deploying fresh contract
      const unauthorizedInit = simnet.callPublicFn(
        contractName,
        'initialize-contract',
        [],
        alice
      )
      expect(unauthorizedInit.result).toBeErr(Cl.uint(100)) // ERR-UNAUTHORIZED
    })
  })

  describe('User Registration', () => {
    it('should register user successfully', () => {
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      
      const registerResult = simnet.callPublicFn(
        contractName,
        'register-user',
        [publicKey, phoneHash],
        alice
      )
      
      expect(registerResult.result).toBeOk(Cl.uint(1001)) // Returns current tick
    })

    it('should prevent duplicate registration', () => {
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      
      // First registration
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash], alice)
      
      // Second registration should fail
      const duplicateResult = simnet.callPublicFn(
        contractName,
        'register-user',
        [publicKey, phoneHash],
        alice
      )
      
      expect(duplicateResult.result).toBeErr(Cl.uint(100)) // ERR-UNAUTHORIZED
    })

    it('should retrieve user profile after registration', () => {
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash], alice)
      
      const profile = simnet.callReadOnlyFn(
        contractName,
        'get-user-profile',
        [Cl.principal(alice)],
        alice
      )
      
      expect(profile.result).toBeSome()
    })
  })

  describe('Balance Management', () => {
    beforeEach(() => {
      // Register Alice for balance tests
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash], alice)
    })

    it('should deposit funds successfully', () => {
      const depositResult = simnet.callPublicFn(
        contractName,
        'deposit',
        [Cl.uint(1000)],
        alice
      )
      
      expect(depositResult.result).toBeOk(Cl.uint(1000))
      
      const balance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(alice)],
        alice
      )
      
      expect(balance.result).toBe(Cl.uint(1000))
    })

    it('should reject zero deposits', () => {
      const depositResult = simnet.callPublicFn(
        contractName,
        'deposit',
        [Cl.uint(0)],
        alice
      )
      
      expect(depositResult.result).toBeErr(Cl.uint(106)) // ERR-INVALID-AMOUNT
    })

    it('should reject deposits from unregistered users', () => {
      const depositResult = simnet.callPublicFn(
        contractName,
        'deposit',
        [Cl.uint(1000)],
        bob
      )
      
      expect(depositResult.result).toBeErr(Cl.uint(105)) // ERR-USER-NOT-REGISTERED
    })
  })

  describe('2FA Code Generation', () => {
    beforeEach(() => {
      // Register Alice
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash], alice)
    })

    it('should generate standalone 2FA code', () => {
      const codeHash = Cl.bufferFromHex('1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef')
      
      const codeResult = simnet.callPublicFn(
        contractName,
        'generate-standalone-2fa-code',
        [codeHash],
        alice
      )
      
      expect(codeResult.result).toBeOk() // Returns current tick
    })

    it('should verify 2FA code validity', () => {
      const codeHash = Cl.bufferFromHex('1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef')
      
      // Generate code
      simnet.callPublicFn(contractName, 'generate-standalone-2fa-code', [codeHash], alice)
      
      // Check validity
      const isValid = simnet.callReadOnlyFn(
        contractName,
        'is-code-valid',
        [Cl.principal(alice), codeHash],
        alice
      )
      
      expect(isValid.result).toBe(Cl.bool(true))
    })

    it('should verify 2FA code successfully', () => {
      const codeHash = Cl.bufferFromHex('1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef')
      
      // Generate and verify code
      simnet.callPublicFn(contractName, 'generate-standalone-2fa-code', [codeHash], alice)
      
      const verifyResult = simnet.callPublicFn(
        contractName,
        'verify-2fa-code',
        [codeHash],
        alice
      )
      
      expect(verifyResult.result).toBeOk(Cl.bool(true))
    })

    it('should mark code as used after verification', () => {
      const codeHash = Cl.bufferFromHex('1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef')
      
      // Generate, verify, then check if still valid
      simnet.callPublicFn(contractName, 'generate-standalone-2fa-code', [codeHash], alice)
      simnet.callPublicFn(contractName, 'verify-2fa-code', [codeHash], alice)
      
      const isValid = simnet.callReadOnlyFn(
        contractName,
        'is-code-valid',
        [Cl.principal(alice), codeHash],
        alice
      )
      
      expect(isValid.result).toBe(Cl.bool(false))
    })
  })

  describe('Payment System', () => {
    beforeEach(() => {
      // Register Alice and Bob
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash1 = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      const phoneHash2 = Cl.bufferFromHex('b1c2d3e4f5a6789012345678901234567890abcdef1234567890abcdef123456')
      
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash1], alice)
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash2], bob)
      
      // Give Alice some funds
      simnet.callPublicFn(contractName, 'deposit', [Cl.uint(1000)], alice)
    })

    it('should initiate payment without 2FA', () => {
      const paymentResult = simnet.callPublicFn(
        contractName,
        'initiate-payment',
        [Cl.principal(bob), Cl.uint(100), Cl.bool(false)],
        alice
      )
      
      expect(paymentResult.result).toBeOk()
      
      // Check balances updated immediately
      const aliceBalance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(alice)],
        alice
      )
      const bobBalance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(bob)],
        bob
      )
      
      expect(aliceBalance.result).toBe(Cl.uint(900))
      expect(bobBalance.result).toBe(Cl.uint(100))
    })

    it('should initiate payment with 2FA requirement', () => {
      const paymentResult = simnet.callPublicFn(
        contractName,
        'initiate-payment',
        [Cl.principal(bob), Cl.uint(100), Cl.bool(true)],
        alice
      )
      
      expect(paymentResult.result).toBeOk()
      
      // Balances should not change yet
      const aliceBalance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(alice)],
        alice
      )
      
      expect(aliceBalance.result).toBe(Cl.uint(1000)) // Still original amount
    })

    it('should complete payment with valid 2FA', () => {
      // Initiate payment with 2FA
      const paymentResult = simnet.callPublicFn(
        contractName,
        'initiate-payment',
        [Cl.principal(bob), Cl.uint(100), Cl.bool(true)],
        alice
      )
      
      const paymentId = Cl.uint(1) // First payment
      const codeHash = Cl.bufferFromHex('1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef')
      
      // Generate 2FA code for payment
      simnet.callPublicFn(contractName, 'generate-2fa-code', [codeHash, paymentId], alice)
      
      // Complete payment with 2FA
      const completeResult = simnet.callPublicFn(
        contractName,
        'complete-payment-with-2fa',
        [paymentId, codeHash],
        alice
      )
      
      expect(completeResult.result).toBeOk(Cl.bool(true))
      
      // Check balances updated
      const aliceBalance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(alice)],
        alice
      )
      const bobBalance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(bob)],
        bob
      )
      
      expect(aliceBalance.result).toBe(Cl.uint(900))
      expect(bobBalance.result).toBe(Cl.uint(100))
    })

    it('should reject payment with insufficient balance', () => {
      const paymentResult = simnet.callPublicFn(
        contractName,
        'initiate-payment',
        [Cl.principal(bob), Cl.uint(2000)], // More than Alice's 1000
        alice
      )
      
      expect(paymentResult.result).toBeErr(Cl.uint(104)) // ERR-INSUFFICIENT-BALANCE
    })

    it('should allow payment cancellation', () => {
      // Initiate payment with 2FA
      simnet.callPublicFn(
        contractName,
        'initiate-payment',
        [Cl.principal(bob), Cl.uint(100), Cl.bool(true)],
        alice
      )
      
      const paymentId = Cl.uint(1)
      
      // Cancel payment
      const cancelResult = simnet.callPublicFn(
        contractName,
        'cancel-payment',
        [paymentId],
        alice
      )
      
      expect(cancelResult.result).toBeOk(Cl.bool(true))
    })
  })

  describe('Account Management', () => {
    beforeEach(() => {
      // Register Alice
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash], alice)
      simnet.callPublicFn(contractName, 'deposit', [Cl.uint(1000)], alice)
    })

    it('should deactivate account', () => {
      const deactivateResult = simnet.callPublicFn(
        contractName,
        'deactivate-account',
        [],
        alice
      )
      
      expect(deactivateResult.result).toBeOk(Cl.bool(true))
    })

    it('should perform emergency withdrawal with 2FA', () => {
      const codeHash = Cl.bufferFromHex('emergency123456789abcdef1234567890abcdef1234567890abcdef1234567890ab')
      
      // Generate 2FA code
      simnet.callPublicFn(contractName, 'generate-standalone-2fa-code', [codeHash], alice)
      
      // Emergency withdrawal
      const withdrawResult = simnet.callPublicFn(
        contractName,
        'emergency-withdraw',
        [codeHash],
        alice
      )
      
      expect(withdrawResult.result).toBeOk(Cl.uint(1000)) // Returns withdrawn amount
      
      // Balance should be zero
      const balance = simnet.callReadOnlyFn(
        contractName,
        'get-user-balance',
        [Cl.principal(alice)],
        alice
      )
      
      expect(balance.result).toBe(Cl.uint(0))
    })

    it('should update phone hash with 2FA', () => {
      const codeHash = Cl.bufferFromHex('update1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab')
      const newPhoneHash = Cl.bufferFromHex('new123456789abcdef1234567890abcdef1234567890abcdef1234567890abcd')
      
      // Generate 2FA code
      simnet.callPublicFn(contractName, 'generate-standalone-2fa-code', [codeHash], alice)
      
      // Update phone hash
      const updateResult = simnet.callPublicFn(
        contractName,
        'update-phone-hash',
        [newPhoneHash, codeHash],
        alice
      )
      
      expect(updateResult.result).toBeOk(Cl.bool(true))
    })
  })

  describe('Edge Cases', () => {
    it('should reject operations on uninitialized contract', () => {
      // Deploy fresh contract without initialization
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      
      // Try to register without initialization
      const registerResult = simnet.callPublicFn(
        'uninitialized-contract', // Assuming we have an uninitialized version
        'register-user',
        [publicKey, phoneHash],
        alice
      )
      
      expect(registerResult.result).toBeErr(Cl.uint(108)) // ERR-CONTRACT-NOT-INITIALIZED
    })

    it('should handle timestamp progression correctly', () => {
      const timestamp1 = simnet.callReadOnlyFn(
        contractName,
        'get-current-timestamp',
        [],
        alice
      )
      
      // Perform some operation to advance timestamp
      const publicKey = Cl.bufferFromHex('02' + '00'.repeat(32))
      const phoneHash = Cl.bufferFromHex('a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456')
      simnet.callPublicFn(contractName, 'register-user', [publicKey, phoneHash], alice)
      
      const timestamp2 = simnet.callReadOnlyFn(
        contractName,
        'get-current-timestamp',
        [],
        alice
      )
      
      expect(Number(timestamp2.result)).toBeGreaterThan(Number(timestamp1.result))
    })
  })
})