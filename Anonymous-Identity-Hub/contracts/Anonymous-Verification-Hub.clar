;; Privacy-Preserving Credential Verification System
;; A zero-knowledge proof-based digital credential platform that enables anonymous
;; verification of credentials without exposing personal information or identity.
;; Supports multiple credential types, issuer authorization, and cryptographic proof validation.

;;  ERROR CONSTANTS 
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u101))
(define-constant ERR-DUPLICATE-ENTRY-EXISTS (err u102))
(define-constant ERR-INVALID-CRYPTOGRAPHIC-PROOF (err u103))
(define-constant ERR-CREDENTIAL-EXPIRED (err u104))
(define-constant ERR-CREDENTIAL-REVOKED (err u105))
(define-constant ERR-SIGNATURE-VERIFICATION-FAILED (err u106))
(define-constant ERR-INSUFFICIENT-VERIFICATION-RIGHTS (err u107))
(define-constant ERR-CONTRACT-PAUSED (err u108))
(define-constant ERR-INVALID-SCHEMA-CONFIGURATION (err u109))

;;  SYSTEM CONSTANTS
(define-constant contract-administrator tx-sender)
(define-constant maximum-schema-fields u20)
(define-constant minimum-schema-fields u1)
(define-constant maximum-field-name-length u50)
(define-constant maximum-schema-name-length u100)
(define-constant maximum-description-length u500)
(define-constant maximum-revocation-reason-length u200)

;;  PRIMARY DATA MAPS

;; Credential type definitions and metadata
(define-map credential-type-registry
    { type-identifier: uint }
    {
        type-name: (string-ascii 100),
        detailed-description: (string-ascii 500),
        mandatory-attribute-list: (list 20 (string-ascii 50)),
        authorized-issuer-principal: principal,
        creation-block-height: uint,
        active-status: bool
    }
)

;; Cryptographic commitments for issued credentials
(define-map issued-credential-commitments
    { cryptographic-commitment-hash: (buff 32) }
    {
        associated-type-identifier: uint,
        issuing-authority-principal: principal,
        issuance-block-height: uint,
        optional-expiration-height: (optional uint),
        revocation-status: bool,
        revocation-explanation: (optional (string-ascii 200))
    }
)

;; Zero-knowledge proof verification records
(define-map verified-proof-registry
    { unique-proof-identifier: uint }
    {
        referenced-commitment-hash: (buff 32),
        submitted-proof-hash: (buff 32),
        verifying-party-principal: principal,
        verification-block-height: uint,
        proof-claim-category: (string-ascii 100),
        validation-result-status: bool
    }
)

;; Issuer authorization management
(define-map credential-issuer-permissions
    { credential-type-id: uint, issuer-principal-address: principal }
    { 
        authorization-block-height: uint, 
        authorizing-admin-principal: principal,
        permission-active-status: bool
    }
)

;; Verifier access control system
(define-map credential-verification-privileges
    { verifier-principal-address: principal, accessible-credential-type: uint }
    { 
        verification-permission-granted: bool,
        permission-granter-principal: principal,
        grant-issuance-block-height: uint,
        access-level-description: (string-ascii 100)
    }
)

;;  SYSTEM STATE VARIABLES 
(define-data-var next-available-type-id uint u1)
(define-data-var next-available-proof-id uint u1)
(define-data-var system-emergency-pause-status bool false)
(define-data-var total-issued-credentials uint u0)
(define-data-var total-verified-proofs uint u0)

;;  UTILITY AND VALIDATION FUNCTIONS 

;; Cryptographic signature validation using secp256k1
(define-private (validate-cryptographic-signature 
    (message-to-verify (buff 32)) 
    (provided-signature (buff 65)) 
    (signer-public-key (buff 33))
)
    (secp256k1-verify message-to-verify provided-signature signer-public-key)
)

;; Secure data hashing using SHA256
(define-private (generate-secure-hash (input-data (buff 1024)))
    (sha256 input-data)
)

;; Combine and hash two buffer inputs
(define-private (merge-and-hash-buffers (first-buffer (buff 32)) (second-buffer (buff 32)))
    (sha256 (concat first-buffer second-buffer))
)

;; Credential expiration status checker
(define-private (check-credential-expiration-status (expiration-height-option (optional uint)))
    (match expiration-height-option
        expiration-block (>= stacks-block-height expiration-block)
        false
    )
)

;; Schema field configuration validator
(define-private (validate-credential-schema-fields (field-list (list 20 (string-ascii 50))))
    (let
        (
            (field-count (len field-list))
        )
        (and 
            (>= field-count minimum-schema-fields)
            (<= field-count maximum-schema-fields)
            (> field-count u0)
        )
    )
)

;; Administrator privilege verification
(define-private (verify-administrator-privileges (requesting-principal principal))
    (is-eq requesting-principal contract-administrator)
)

;; Principal address validator
(define-private (validate-principal-address (address principal))
    (not (is-eq address contract-administrator))
)

;; System pause status checker
(define-private (ensure-system-operational)
    (not (var-get system-emergency-pause-status))
)

;; Create new credential type schema
(define-public (register-new-credential-type 
    (type-name (string-ascii 100))
    (detailed-description (string-ascii 500))
    (mandatory-attribute-list (list 20 (string-ascii 50)))
)
    (let
        (
            (new-type-identifier (var-get next-available-type-id))
            (validated-type-name type-name)
            (validated-description detailed-description)
            (validated-field-list mandatory-attribute-list)
        )
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (validate-credential-schema-fields validated-field-list) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (> (len validated-type-name) u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (<= (len validated-description) maximum-description-length) ERR-INVALID-SCHEMA-CONFIGURATION)
        
        (map-set credential-type-registry
            { type-identifier: new-type-identifier }
            {
                type-name: validated-type-name,
                detailed-description: validated-description,
                mandatory-attribute-list: validated-field-list,
                authorized-issuer-principal: tx-sender,
                creation-block-height: stacks-block-height,
                active-status: true
            }
        )
        
        (var-set next-available-type-id (+ new-type-identifier u1))
        (ok new-type-identifier)
    )
)

;; Deactivate existing credential type
(define-public (deactivate-credential-type (type-identifier uint))
    (let
        (
            (validated-type-id type-identifier)
            (existing-type-data (unwrap! (map-get? credential-type-registry { type-identifier: validated-type-id }) ERR-CREDENTIAL-NOT-FOUND))
        )
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> validated-type-id u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (get active-status existing-type-data) ERR-CREDENTIAL-NOT-FOUND)
        
        (map-set credential-type-registry
            { type-identifier: validated-type-id }
            (merge existing-type-data { active-status: false })
        )
        (ok true)
    )
)

;;  ISSUER AUTHORIZATION MANAGEMENT

;; Grant credential issuance permissions
(define-public (grant-issuer-authorization 
    (credential-type-id uint) 
    (issuer-principal-address principal)
)
    (let
        (
            (validated-type-id credential-type-id)
            (validated-issuer-address issuer-principal-address)
            (credential-type-info (unwrap! (map-get? credential-type-registry { type-identifier: validated-type-id }) ERR-CREDENTIAL-NOT-FOUND))
            (safe-issuer-key { credential-type-id: validated-type-id, issuer-principal-address: validated-issuer-address })
        )
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> validated-type-id u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (get active-status credential-type-info) ERR-CREDENTIAL-NOT-FOUND)
        
        (map-set credential-issuer-permissions
            safe-issuer-key
            { 
                authorization-block-height: stacks-block-height,
                authorizing-admin-principal: tx-sender,
                permission-active-status: true
            }
        )
        (ok true)
    )
)

;; Revoke issuer authorization
(define-public (revoke-issuer-authorization 
    (credential-type-id uint) 
    (issuer-principal-address principal)
)
    (let
        (
            (validated-type-id credential-type-id)
            (validated-issuer-address issuer-principal-address)
            (safe-issuer-key { credential-type-id: validated-type-id, issuer-principal-address: validated-issuer-address })
            (existing-permission (unwrap! (map-get? credential-issuer-permissions safe-issuer-key) ERR-CREDENTIAL-NOT-FOUND))
        )
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> validated-type-id u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        
        (map-set credential-issuer-permissions
            safe-issuer-key
            (merge existing-permission { permission-active-status: false })
        )
        (ok true)
    )
)

;;  CREDENTIAL ISSUANCE SYSTEM 

;; Issue new credential commitment
(define-public (issue-new-credential-commitment
    (cryptographic-commitment-hash (buff 32))
    (associated-type-identifier uint)
    (optional-expiration-height (optional uint))
)
    (let
        (
            (validated-commitment-hash cryptographic-commitment-hash)
            (validated-type-id associated-type-identifier)
            (validated-expiration optional-expiration-height)
            (credential-type-info (unwrap! (map-get? credential-type-registry { type-identifier: validated-type-id }) ERR-CREDENTIAL-NOT-FOUND))
            (issuer-authorization-status (default-to 
                { authorization-block-height: u0, authorizing-admin-principal: contract-administrator, permission-active-status: false }
                (map-get? credential-issuer-permissions { credential-type-id: validated-type-id, issuer-principal-address: tx-sender })
            ))
        )
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> validated-type-id u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (> (len validated-commitment-hash) u0) ERR-INVALID-CRYPTOGRAPHIC-PROOF)
        (asserts! (get active-status credential-type-info) ERR-CREDENTIAL-NOT-FOUND)
        (asserts! (or 
            (is-eq tx-sender (get authorized-issuer-principal credential-type-info)) 
            (get permission-active-status issuer-authorization-status)
        ) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (is-none (map-get? issued-credential-commitments { cryptographic-commitment-hash: validated-commitment-hash })) ERR-DUPLICATE-ENTRY-EXISTS)
        
        ;; Validate expiration if provided
        (asserts! (match validated-expiration
            expiration-block (> expiration-block stacks-block-height)
            true
        ) ERR-INVALID-CRYPTOGRAPHIC-PROOF)
        
        (map-set issued-credential-commitments
            { cryptographic-commitment-hash: validated-commitment-hash }
            {
                associated-type-identifier: validated-type-id,
                issuing-authority-principal: tx-sender,
                issuance-block-height: stacks-block-height,
                optional-expiration-height: validated-expiration,
                revocation-status: false,
                revocation-explanation: none
            }
        )
        
        (var-set total-issued-credentials (+ (var-get total-issued-credentials) u1))
        (ok true)
    )
)

;; Revoke existing credential
(define-public (revoke-existing-credential 
    (cryptographic-commitment-hash (buff 32))
    (revocation-explanation (string-ascii 200))
)
    (let
        (
            (validated-commitment-hash cryptographic-commitment-hash)
            (validated-explanation revocation-explanation)
            (existing-credential (unwrap! (map-get? issued-credential-commitments { cryptographic-commitment-hash: validated-commitment-hash }) ERR-CREDENTIAL-NOT-FOUND))
        )
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> (len validated-commitment-hash) u0) ERR-INVALID-CRYPTOGRAPHIC-PROOF)
        (asserts! (<= (len validated-explanation) maximum-revocation-reason-length) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (is-eq tx-sender (get issuing-authority-principal existing-credential)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (not (get revocation-status existing-credential)) ERR-DUPLICATE-ENTRY-EXISTS)
        
        (map-set issued-credential-commitments
            { cryptographic-commitment-hash: validated-commitment-hash }
            (merge existing-credential {
                revocation-status: true,
                revocation-explanation: (some validated-explanation)
            })
        )
        (ok true)
    )
)

;;  VERIFIER PRIVILEGE MANAGEMENT 

;; Grant verification privileges
(define-public (grant-verification-privileges 
    (verifier-principal-address principal) 
    (accessible-credential-type uint)
    (access-level-description (string-ascii 100))
)
    (let
        (
            (validated-verifier-address verifier-principal-address)
            (validated-credential-type accessible-credential-type)
            (validated-access-description access-level-description)
            (credential-type-info (unwrap! (map-get? credential-type-registry { type-identifier: validated-credential-type }) ERR-CREDENTIAL-NOT-FOUND))
            (safe-verifier-key { verifier-principal-address: validated-verifier-address, accessible-credential-type: validated-credential-type })
        )
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> validated-credential-type u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (> (len validated-access-description) u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (get active-status credential-type-info) ERR-CREDENTIAL-NOT-FOUND)
        
        (map-set credential-verification-privileges
            safe-verifier-key
            {
                verification-permission-granted: true,
                permission-granter-principal: tx-sender,
                grant-issuance-block-height: stacks-block-height,
                access-level-description: validated-access-description
            }
        )
        (ok true)
    )
)

;;  ZERO-KNOWLEDGE PROOF VERIFICATION 

;; Verify submitted zero-knowledge proof
(define-public (verify-submitted-zk-proof
    (referenced-commitment-hash (buff 32))
    (submitted-proof-hash (buff 32))
    (proof-claim-category (string-ascii 100))
    (cryptographic-signature (buff 65))
    (signer-public-key (buff 33))
)
    (let
        (
            (validated-commitment-hash referenced-commitment-hash)
            (validated-proof-hash submitted-proof-hash)
            (validated-claim-category proof-claim-category)
            (validated-signature cryptographic-signature)
            (validated-public-key signer-public-key)
            (referenced-credential (unwrap! (map-get? issued-credential-commitments { cryptographic-commitment-hash: validated-commitment-hash }) ERR-CREDENTIAL-NOT-FOUND))
            (new-proof-identifier (var-get next-available-proof-id))
            (combined-message-hash (merge-and-hash-buffers validated-commitment-hash validated-proof-hash))
            (verifier-privileges (map-get? credential-verification-privileges 
                { verifier-principal-address: tx-sender, accessible-credential-type: (get associated-type-identifier referenced-credential) }
            ))
        )
        (asserts! (ensure-system-operational) ERR-CONTRACT-PAUSED)
        (asserts! (> (len validated-commitment-hash) u0) ERR-INVALID-CRYPTOGRAPHIC-PROOF)
        (asserts! (> (len validated-proof-hash) u0) ERR-INVALID-CRYPTOGRAPHIC-PROOF)
        (asserts! (> (len validated-claim-category) u0) ERR-INVALID-SCHEMA-CONFIGURATION)
        (asserts! (is-eq (len validated-signature) u65) ERR-SIGNATURE-VERIFICATION-FAILED)
        (asserts! (is-eq (len validated-public-key) u33) ERR-SIGNATURE-VERIFICATION-FAILED)
        (asserts! (not (get revocation-status referenced-credential)) ERR-CREDENTIAL-REVOKED)
        (asserts! (not (check-credential-expiration-status (get optional-expiration-height referenced-credential))) ERR-CREDENTIAL-EXPIRED)
        
        ;; Verify access privileges
        (asserts! (match verifier-privileges
            privilege-record (get verification-permission-granted privilege-record)
            false
        ) ERR-INSUFFICIENT-VERIFICATION-RIGHTS)
        
        ;; Validate cryptographic signature
        (asserts! (validate-cryptographic-signature combined-message-hash validated-signature validated-public-key) ERR-SIGNATURE-VERIFICATION-FAILED)
        
        ;; Record successful proof verification
        (map-set verified-proof-registry
            { unique-proof-identifier: new-proof-identifier }
            {
                referenced-commitment-hash: validated-commitment-hash,
                submitted-proof-hash: validated-proof-hash,
                verifying-party-principal: tx-sender,
                verification-block-height: stacks-block-height,
                proof-claim-category: validated-claim-category,
                validation-result-status: true
            }
        )
        
        (var-set next-available-proof-id (+ new-proof-identifier u1))
        (var-set total-verified-proofs (+ (var-get total-verified-proofs) u1))
        (ok new-proof-identifier)
    )
)

;;  INFORMATION RETRIEVAL FUNCTIONS 

;; Retrieve credential type information
(define-read-only (get-credential-type-details (type-identifier uint))
    (map-get? credential-type-registry { type-identifier: type-identifier })
)

;; Retrieve credential commitment information
(define-read-only (get-credential-commitment-details (cryptographic-commitment-hash (buff 32)))
    (map-get? issued-credential-commitments { cryptographic-commitment-hash: cryptographic-commitment-hash })
)

;; Retrieve proof verification record
(define-read-only (get-proof-verification-record (unique-proof-identifier uint))
    (map-get? verified-proof-registry { unique-proof-identifier: unique-proof-identifier })
)

;; Check issuer authorization status
(define-read-only (check-issuer-authorization-status (credential-type-id uint) (issuer-principal-address principal))
    (match (map-get? credential-issuer-permissions { credential-type-id: credential-type-id, issuer-principal-address: issuer-principal-address })
        authorization-record (get permission-active-status authorization-record)
        false
    )
)

;; Check verifier privilege status
(define-read-only (check-verifier-privilege-status (verifier-principal-address principal) (accessible-credential-type uint))
    (match (map-get? credential-verification-privileges { verifier-principal-address: verifier-principal-address, accessible-credential-type: accessible-credential-type })
        privilege-record (get verification-permission-granted privilege-record)
        false
    )
)

;; Validate credential current status
(define-read-only (validate-credential-current-status (cryptographic-commitment-hash (buff 32)))
    (match (map-get? issued-credential-commitments { cryptographic-commitment-hash: cryptographic-commitment-hash })
        credential-record 
            (and 
                (not (get revocation-status credential-record))
                (not (check-credential-expiration-status (get optional-expiration-height credential-record)))
            )
        false
    )
)

;; Retrieve comprehensive system information
(define-read-only (get-system-information-summary)
    {
        system-administrator: contract-administrator,
        emergency-pause-active: (var-get system-emergency-pause-status),
        next-type-identifier: (var-get next-available-type-id),
        next-proof-identifier: (var-get next-available-proof-id),
        total-credentials-issued: (var-get total-issued-credentials),
        total-proofs-verified: (var-get total-verified-proofs),
        current-block-height: stacks-block-height
    }
)

;; ===== SYSTEM ADMINISTRATION FUNCTIONS =====

;; Emergency system pause control
(define-public (toggle-emergency-system-pause)
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (var-set system-emergency-pause-status (not (var-get system-emergency-pause-status)))
        (ok (var-get system-emergency-pause-status))
    )
)

;; System statistics and health check
(define-read-only (get-system-health-statistics)
    (let
        (
            (current-type-count (- (var-get next-available-type-id) u1))
            (current-proof-count (- (var-get next-available-proof-id) u1))
        )
        {
            active-credential-types: current-type-count,
            verified-proof-submissions: current-proof-count,
            total-issued-credentials: (var-get total-issued-credentials),
            system-operational-status: (ensure-system-operational),
            administrator-principal: contract-administrator
        }
    )
)