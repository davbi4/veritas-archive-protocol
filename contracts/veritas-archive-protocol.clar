;; veritas-archive-protocol

;; Deployer address stored at initialization
(define-constant contract-deployer tx-sender)

;; Error constants for various failure conditions
(define-constant ERR_UNAUTHORIZED_CALLER (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_INVALID_LENGTH (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_ADDRESS (err u306))
(define-constant ERR_LABEL_ERROR (err u307))
(define-constant ERR_FORBIDDEN_ACTION (err u308))

;; Global counter tracking total records created
(define-data-var record-id-sequence uint u0)

;; Primary storage for record metadata
(define-map record-metadata-store
  { record-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-address: principal,
    data-size: uint,
    created-at-block: uint,
    description-field: (string-ascii 128),
    label-collection: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for permission management
(define-map access-control-list
  { record-id: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Validates individual label format and length constraints
(define-private (is-label-valid (label-input (string-ascii 32)))
  (and 
    (> (len label-input) u0)
    (< (len label-input) u33)
  )
)

;; Emergency override function for contract deployer
(define-public (execute-emergency-override 
  (record-id uint)
  (justification (string-ascii 128))
  (override-code (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-deployer (is-eq tx-sender contract-deployer))
      (current-block block-height)
      (record-age (- current-block (get created-at-block record-info)))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! is-deployer ERR_UNAUTHORIZED_CALLER)
    (asserts! (> (len justification) u10) ERR_INVALID_LENGTH)
    (asserts! (<= (len justification) u128) ERR_INVALID_LENGTH)
    (asserts! (> (len override-code) u8) ERR_INVALID_INPUT)
    (asserts! (<= (len override-code) u32) ERR_INVALID_LENGTH)
    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_ADDRESS)
    (asserts! (not (is-eq temporary-owner (get owner-address record-info))) ERR_PERMISSION_DENIED)
    (asserts! (or 
      (>= record-age u1000)
      (> (get data-size record-info) u50000000)) ERR_PERMISSION_DENIED)
    (asserts! (or 
      (is-eq override-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq override-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq override-code "SECURITY_BREACH_OVERRIDE")) ERR_LABEL_ERROR)

    (begin
      (map-set record-metadata-store
        { record-id: record-id }
        (merge record-info { owner-address: temporary-owner }))

      (map-set access-control-list
        { record-id: record-id, authorized-principal: contract-deployer }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get owner-address record-info),
        new-authority: temporary-owner,
        override-block: current-block,
        emergency-code: override-code,
        reason: justification
      })
    )
  )
)

;; Creates audit trail entry for record actions
(define-public (generate-audit-entry 
  (record-id uint)
  (action-type (string-ascii 32))
  (audit-details (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-has-access (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))))
      (is-authorized (or 
        (is-eq (get owner-address record-info) tx-sender)
        caller-has-access
        (is-eq tx-sender contract-deployer)))
      (audit-identifier (+ (var-get record-id-sequence) u1000000))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! is-authorized ERR_PERMISSION_DENIED)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len action-type) u32) ERR_INVALID_LENGTH)
    (asserts! (> (len audit-details) u0) ERR_INVALID_LENGTH)
    (asserts! (<= (len audit-details) u128) ERR_INVALID_LENGTH)
    (asserts! (or 
      (is-eq action-type "CREATED")
      (is-eq action-type "ACCESSED") 
      (is-eq action-type "MODIFIED")
      (is-eq action-type "PERMISSION_GRANTED")
      (is-eq action-type "PERMISSION_REVOKED")
      (is-eq action-type "AUTHORITY_TRANSFERRED")
      (is-eq action-type "DELETED")) ERR_LABEL_ERROR)

    (let
      (
        (audit-record {
          audit-id: audit-identifier,
          target-entry: record-id,
          action-performed: action-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: audit-details,
          entry-owner: (get owner-address record-info)
        })
      )
      (ok audit-record)
    )
  )
)

;; Permanently removes record from storage
(define-public (delete-record-permanently 
  (record-id uint)
  (confirmation-string (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-owner (is-eq (get owner-address record-info) tx-sender))
      (is-deployer (is-eq tx-sender contract-deployer))
      (expected-confirmation (concat (concat "DELETE_" (get identifier-string record-info)) "_CONFIRM"))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or is-owner is-deployer) ERR_PERMISSION_DENIED)
    (asserts! (> (len confirmation-string) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len confirmation-string) u64) ERR_INVALID_LENGTH)
    (asserts! (>= (- block-height (get created-at-block record-info)) u10) ERR_PERMISSION_DENIED)
    (asserts! (<= (get data-size record-info) u100000000) ERR_INVALID_LENGTH)

    (begin
      (map-delete record-metadata-store { record-id: record-id })
      (clear-access-entries record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get owner-address record-info),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

;; Checks if principal has required access level
(define-public (check-access-permission 
  (record-id uint) 
  (principal-to-check principal)
  (access-mode (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-owner (is-eq (get owner-address record-info) principal-to-check))
      (has-explicit-access (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: principal-to-check }))))
      (is-deployer (is-eq principal-to-check contract-deployer))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (not (is-eq principal-to-check 'SP000000000000000000002Q6VF78)) ERR_INVALID_ADDRESS)
    (asserts! (> (len access-mode) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len access-mode) u16) ERR_INVALID_LENGTH)

    (let
      (
        (access-granted 
          (if (is-eq access-mode "read")
            (or is-owner has-explicit-access is-deployer)
            (if (is-eq access-mode "write") 
              (or is-owner is-deployer)
              (if (is-eq access-mode "admin")
                is-owner
                false))))
      )
      (asserts! access-granted ERR_PERMISSION_DENIED)

      (ok {
        access-granted: access-granted,
        is-owner: is-owner,
        has-permission: has-explicit-access,
        is-controller: is-deployer,
        access-type: access-mode
      })
    )
  )
)

;; Updates record description and labels
(define-public (modify-record-metadata 
  (record-id uint) 
  (new-description (string-ascii 128))
  (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (existing-record (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-has-access (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address existing-record) tx-sender)
      caller-has-access) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-description) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len new-description) u129) ERR_INVALID_LENGTH)
    (asserts! (validate-label-collection new-labels) ERR_LABEL_ERROR)

    (map-set record-metadata-store
      { record-id: record-id }
      (merge existing-record {
        description-field: new-description,
        label-collection: new-labels
      }))

    (ok true)
  )
)


;; Validates entire label collection structure
(define-private (validate-label-collection (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter is-label-valid label-list)) (len label-list))
  )
)

;; Checks if record exists in storage
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? record-metadata-store { record-id: record-id }))
)

;; Verifies if given principal owns the record
(define-private (is-record-owner (record-id uint) (principal-to-check principal))
  (match (map-get? record-metadata-store { record-id: record-id })
    record-info (is-eq (get owner-address record-info) principal-to-check)
    false
  )
)

;; Retrieves data size for specified record
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? record-metadata-store { record-id: record-id })
    )
  )
)

;; Placeholder for clearing access control entries
(define-private (clear-access-entries (record-id uint))
  true
)

;; Updates access control list for a principal
(define-private (update-access-control (principal-target principal) (operation-context { entry-id: uint, permission: bool, success: bool }))
  (begin
    (if (get permission operation-context)
      (map-set access-control-list
        { record-id: (get entry-id operation-context), authorized-principal: principal-target }
        { has-access: true })
      (map-delete access-control-list
        { record-id: (get entry-id operation-context), authorized-principal: principal-target }))
    operation-context
  )
)

;; Creates new record with metadata and initial permissions
(define-public (create-new-record 
  (identifier (string-ascii 64))
  (size-in-bytes uint)
  (description (string-ascii 128))
  (labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-id-sequence) u1))
    )
    (asserts! (> (len identifier) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len identifier) u65) ERR_INVALID_LENGTH)
    (asserts! (> size-in-bytes u0) ERR_INVALID_INPUT)
    (asserts! (< size-in-bytes u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len description) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len description) u129) ERR_INVALID_LENGTH)
    (asserts! (validate-label-collection labels) ERR_LABEL_ERROR)

    (map-insert record-metadata-store
      { record-id: new-record-id }
      {
        identifier-string: identifier,
        owner-address: tx-sender,
        data-size: size-in-bytes,
        created-at-block: block-height,
        description-field: description,
        label-collection: labels
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set record-id-sequence new-record-id)
    (ok new-record-id)
  )
)

;; Transfers ownership of record to new principal
(define-public (change-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_PERMISSION_DENIED)

    (map-set record-metadata-store
      { record-id: record-id }
      (merge record-info { owner-address: new-owner })
    )
    (ok true)
  )
)

