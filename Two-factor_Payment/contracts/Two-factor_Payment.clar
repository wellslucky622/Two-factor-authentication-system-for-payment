;; Two-Factor Authentication Payment Security Smart Contract
;; This contract implements a 2FA system for secure payments on Stacks blockchain

;; Error codes
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-INVALID-2FA (err u101))
(define-constant ERR-EXPIRED-CODE (err u102))
(define-constant ERR-ALREADY-USED (err u103))
(define-constant ERR-INSUFFICIENT-BALANCE (err u104))
(define-constant ERR-USER-NOT-REGISTERED (err u105))
(define-constant ERR-INVALID-AMOUNT (err u106))
(define-constant ERR-PAYMENT-NOT-FOUND (err u107))
(define-constant ERR-CONTRACT-NOT-INITIALIZED (err u108))

;; Contract constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant CODE-VALIDITY-TICKS u100) ;; Code valid for 100 transaction ticks
(define-constant MAX-PAYMENT-AGE u500) ;; Max age for pending payments

;; Data structures
(define-map user-profiles 
  { user: principal }
  {
    public-key: (buff 33),
    phone-hash: (buff 32),
    is-active: bool,
    created-at: uint
  }
)

(define-map two-factor-codes
  { user: principal, code-hash: (buff 32) }
  {
    created-at: uint,
    is-used: bool,
    payment-id: uint
  }
)

(define-map pending-payments
  { payment-id: uint }
  {
    from: principal,
    to: principal,
    amount: uint,
    created-at: uint,
    is-completed: bool,
    requires-2fa: bool
  }
)

(define-map user-balances
  { user: principal }
  { balance: uint }
)

;; Data variables for timestamp simulation
(define-data-var payment-id-nonce uint u0)
(define-data-var global-tick uint u0)
(define-data-var contract-initialized bool false)

;; Helper function to get current tick (simulated timestamp)
(define-private (get-current-tick)
  (begin
    (var-set global-tick (+ (var-get global-tick) u1))
    (var-get global-tick)
  )
)

;; Initialize contract (call once after deployment)
(define-public (initialize-contract)
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (asserts! (not (var-get contract-initialized)) ERR-ALREADY-USED)
    (var-set contract-initialized true)
    (var-set global-tick u1000) ;; Start from a reasonable number
    (ok true)
  )
)

;; Read-only functions
(define-read-only (get-user-profile (user principal))
  (map-get? user-profiles { user: user })
)

(define-read-only (get-user-balance (user principal))
  (default-to u0 (get balance (map-get? user-balances { user: user })))
)

(define-read-only (get-pending-payment (payment-id uint))
  (map-get? pending-payments { payment-id: payment-id })
)

(define-read-only (get-current-timestamp)
  (var-get global-tick)
)

(define-read-only (is-contract-initialized)
  (var-get contract-initialized)
)

(define-read-only (is-code-valid (user principal) (code-hash (buff 32)))
  (match (map-get? two-factor-codes { user: user, code-hash: code-hash })
    code-data 
    (let ((current-tick (var-get global-tick))
          (code-tick (get created-at code-data)))
      (and 
        (not (get is-used code-data))
        (< (- current-tick code-tick) CODE-VALIDITY-TICKS)
      )
    )
    false
  )
)

(define-read-only (get-code-info (user principal) (code-hash (buff 32)))
  (map-get? two-factor-codes { user: user, code-hash: code-hash })
)

;; Public functions

;; Register user with 2FA
(define-public (register-user (public-key (buff 33)) (phone-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-none (map-get? user-profiles { user: tx-sender })) ERR-UNAUTHORIZED)
    (let ((current-tick (get-current-tick)))
      (map-set user-profiles 
        { user: tx-sender }
        {
          public-key: public-key,
          phone-hash: phone-hash,
          is-active: true,
          created-at: current-tick
        }
      )
      (map-set user-balances { user: tx-sender } { balance: u0 })
      (ok current-tick)
    )
  )
)

;; Deposit funds to user balance
(define-public (deposit (amount uint))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (let ((current-balance (get-user-balance tx-sender))
          (current-tick (get-current-tick)))
      (map-set user-balances 
        { user: tx-sender } 
        { balance: (+ current-balance amount) }
      )
      (ok amount)
    )
  )
)

;; Generate 2FA code for payment
(define-public (generate-2fa-code (code-hash (buff 32)) (payment-id uint))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (asserts! (is-some (map-get? pending-payments { payment-id: payment-id })) ERR-PAYMENT-NOT-FOUND)
    (let ((current-tick (get-current-tick)))
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        {
          created-at: current-tick,
          is-used: false,
          payment-id: payment-id
        }
      )
      (ok current-tick)
    )
  )
)

;; Generate standalone 2FA code (not tied to payment)
(define-public (generate-standalone-2fa-code (code-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (let ((current-tick (get-current-tick)))
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        {
          created-at: current-tick,
          is-used: false,
          payment-id: u0
        }
      )
      (ok current-tick)
    )
  )
)

;; Initiate payment with 2FA requirement
(define-public (initiate-payment (to principal) (amount uint) (requires-2fa bool))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (asserts! (is-some (map-get? user-profiles { user: to })) ERR-USER-NOT-REGISTERED)
    (asserts! (>= (get-user-balance tx-sender) amount) ERR-INSUFFICIENT-BALANCE)
    
    (let ((new-payment-id (+ (var-get payment-id-nonce) u1))
          (current-tick (get-current-tick)))
      (var-set payment-id-nonce new-payment-id)
      (map-set pending-payments
        { payment-id: new-payment-id }
        {
          from: tx-sender,
          to: to,
          amount: amount,
          created-at: current-tick,
          is-completed: false,
          requires-2fa: requires-2fa
        }
      )
      
      ;; If 2FA not required, complete payment immediately
      (if (not requires-2fa)
        (begin
          (unwrap! (complete-payment-internal new-payment-id) ERR-UNAUTHORIZED)
          (ok { payment-id: new-payment-id, completed: true })
        )
        (ok { payment-id: new-payment-id, completed: false })
      )
    )
  )
)

;; Complete payment with 2FA verification
(define-public (complete-payment-with-2fa (payment-id uint) (code-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (let ((payment-data (unwrap! (map-get? pending-payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND))
          (current-tick (get-current-tick)))
      (asserts! (is-eq tx-sender (get from payment-data)) ERR-UNAUTHORIZED)
      (asserts! (not (get is-completed payment-data)) ERR-ALREADY-USED)
      (asserts! (get requires-2fa payment-data) ERR-INVALID-2FA)
      
      ;; Verify 2FA code
      (asserts! (is-code-valid tx-sender code-hash) ERR-INVALID-2FA)
      
      ;; Mark code as used
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        (merge 
          (unwrap! (map-get? two-factor-codes { user: tx-sender, code-hash: code-hash }) ERR-INVALID-2FA)
          { is-used: true }
        )
      )
      
      ;; Complete the payment
      (unwrap! (complete-payment-internal payment-id) ERR-UNAUTHORIZED)
      (ok true)
    )
  )
)

;; Complete payment without 2FA (for direct payments)
(define-public (complete-payment-direct (payment-id uint))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (let ((payment-data (unwrap! (map-get? pending-payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND))
          (current-tick (get-current-tick)))
      (asserts! (is-eq tx-sender (get from payment-data)) ERR-UNAUTHORIZED)
      (asserts! (not (get is-completed payment-data)) ERR-ALREADY-USED)
      (asserts! (not (get requires-2fa payment-data)) ERR-INVALID-2FA)
      
      ;; Complete the payment
      (unwrap! (complete-payment-internal payment-id) ERR-UNAUTHORIZED)
      (ok true)
    )
  )
)

;; Internal function to complete payment
(define-private (complete-payment-internal (payment-id uint))
  (let ((payment-data (unwrap! (map-get? pending-payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND)))
    (let (
      (from-user (get from payment-data))
      (to-user (get to payment-data))
      (amount (get amount payment-data))
      (from-balance (get-user-balance from-user))
      (to-balance (get-user-balance to-user))
    )
      ;; Verify sufficient balance again (safety check)
      (asserts! (>= from-balance amount) ERR-INSUFFICIENT-BALANCE)
      
      ;; Update balances
      (map-set user-balances 
        { user: from-user } 
        { balance: (- from-balance amount) }
      )
      (map-set user-balances 
        { user: to-user } 
        { balance: (+ to-balance amount) }
      )
      
      ;; Mark payment as completed
      (map-set pending-payments
        { payment-id: payment-id }
        (merge payment-data { is-completed: true })
      )
      
      (ok true)
    )
  )
)

;; Simple 2FA code verification (without payment)
(define-public (verify-2fa-code (code-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (asserts! (is-code-valid tx-sender code-hash) ERR-INVALID-2FA)
    (let ((current-tick (get-current-tick)))
      ;; Mark code as used
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        (merge 
          (unwrap! (map-get? two-factor-codes { user: tx-sender, code-hash: code-hash }) ERR-INVALID-2FA)
          { is-used: true }
        )
      )
      (ok true)
    )
  )
)

;; Deactivate user account
(define-public (deactivate-account)
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (let ((current-tick (get-current-tick)))
      (map-set user-profiles
        { user: tx-sender }
        (merge 
          (unwrap! (map-get? user-profiles { user: tx-sender }) ERR-USER-NOT-REGISTERED)
          { is-active: false }
        )
      )
      (ok true)
    )
  )
)

;; Reactivate user account with 2FA
(define-public (reactivate-account (code-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (asserts! (is-code-valid tx-sender code-hash) ERR-INVALID-2FA)
    (let ((current-tick (get-current-tick)))
      ;; Mark code as used
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        (merge 
          (unwrap! (map-get? two-factor-codes { user: tx-sender, code-hash: code-hash }) ERR-INVALID-2FA)
          { is-used: true }
        )
      )
      
      ;; Reactivate account
      (map-set user-profiles
        { user: tx-sender }
        (merge 
          (unwrap! (map-get? user-profiles { user: tx-sender }) ERR-USER-NOT-REGISTERED)
          { is-active: true }
        )
      )
      (ok true)
    )
  )
)

;; Update phone hash (for changing phone numbers)
(define-public (update-phone-hash (new-phone-hash (buff 32)) (code-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (asserts! (is-code-valid tx-sender code-hash) ERR-INVALID-2FA)
    (let ((current-tick (get-current-tick)))
      ;; Mark code as used
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        (merge 
          (unwrap! (map-get? two-factor-codes { user: tx-sender, code-hash: code-hash }) ERR-INVALID-2FA)
          { is-used: true }
        )
      )
      
      ;; Update phone hash
      (map-set user-profiles
        { user: tx-sender }
        (merge 
          (unwrap! (map-get? user-profiles { user: tx-sender }) ERR-USER-NOT-REGISTERED)
          { phone-hash: new-phone-hash }
        )
      )
      (ok true)
    )
  )
)

;; Emergency withdrawal (requires 2FA)
(define-public (emergency-withdraw (code-hash (buff 32)))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (asserts! (is-some (map-get? user-profiles { user: tx-sender })) ERR-USER-NOT-REGISTERED)
    (asserts! (is-code-valid tx-sender code-hash) ERR-INVALID-2FA)
    
    (let ((user-balance (get-user-balance tx-sender))
          (current-tick (get-current-tick)))
      (asserts! (> user-balance u0) ERR-INSUFFICIENT-BALANCE)
      
      ;; Mark code as used
      (map-set two-factor-codes
        { user: tx-sender, code-hash: code-hash }
        (merge 
          (unwrap! (map-get? two-factor-codes { user: tx-sender, code-hash: code-hash }) ERR-INVALID-2FA)
          { is-used: true }
        )
      )
      
      ;; Reset balance to zero
      (map-set user-balances { user: tx-sender } { balance: u0 })
      (ok user-balance)
    )
  )
)

;; Cancel pending payment (only by sender)
(define-public (cancel-payment (payment-id uint))
  (begin
    (asserts! (var-get contract-initialized) ERR-CONTRACT-NOT-INITIALIZED)
    (let ((payment-data (unwrap! (map-get? pending-payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND))
          (current-tick (get-current-tick)))
      (asserts! (is-eq tx-sender (get from payment-data)) ERR-UNAUTHORIZED)
      (asserts! (not (get is-completed payment-data)) ERR-ALREADY-USED)
      
      ;; Mark payment as completed to prevent further processing
      (map-set pending-payments
        { payment-id: payment-id }
        (merge payment-data { is-completed: true })
      )
      (ok true)
    )
  )
)

;; Get payment history (last 10 payments for user)
(define-read-only (get-payment-count)
  (var-get payment-id-nonce)
)