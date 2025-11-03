;; title: access-proof
;; version: 1.0.0
;; summary: Purpose-bound access proofs with expiry and revocation.
;; description: Issues and verifies proof tokens bound to a purpose; supports revocation and audit events.

;; constants
(define-constant ERR-ALREADY-EXISTS u200)
(define-constant ERR-NOT-FOUND u201)
(define-constant ERR-EXPIRED u202)
(define-constant ERR-REVOKED u203)
(define-constant MAX-PURPOSE-LEN u50)
(define-constant MAX-REASON-LEN u100)

;; data maps
(define-map proofs
  (tuple (id uint))
  (tuple (subject (buff 32))
         (purpose (string-ascii 50))
         (consent_id uint)
         (valid_until uint)
         (revoked bool)
         (issued_at uint)
         (revoked_at (optional uint))
         (revocation_reason (optional (string-ascii 100)))))

;; helpers
(define-private (assert! (condition bool) (err-code uint))
  (if condition (ok true) (err err-code)))

(define-read-only (get-proof (proof-id uint))
  (map-get? proofs { id: proof-id }))

(define-read-only (verify-proof-at (proof-id uint) (purpose (string-ascii 50)) (at uint))
  (match (map-get? proofs { id: proof-id })
    pr
      (let ((revoked (get revoked pr))
            (until (get valid_until pr))
            (pp (get purpose pr)))
        (and (not revoked) (< at until) (is-eq pp purpose)))
    false))

(define-public (issue-proof
    (proof-id uint)
    (subject (buff 32))
    (purpose (string-ascii 50))
    (consent-id uint)
    (valid-until uint)
    (issued-at uint))
  (begin
(try! (assert! (> valid-until issued-at) ERR-EXPIRED))
(try! (assert! (is-none (map-get? proofs { id: proof-id })) ERR-ALREADY-EXISTS))
    (map-set proofs { id: proof-id }
      { subject: subject,
        purpose: purpose,
        consent_id: consent-id,
        valid_until: valid-until,
        revoked: false,
        issued_at: issued-at,
        revoked_at: none,
        revocation_reason: none })
    (print { event: "proof-issued", id: proof-id, at: issued-at })
    (ok true)))

(define-public (revoke-proof (proof-id uint) (reason (string-ascii 100)) (revoked-at uint))
  (match (map-get? proofs { id: proof-id })
    pr
      (begin
(try! (assert! (not (get revoked pr)) ERR-REVOKED))
        (map-set proofs { id: proof-id }
          { subject: (get subject pr),
            purpose: (get purpose pr),
            consent_id: (get consent_id pr),
            valid_until: (get valid_until pr),
            revoked: true,
            issued_at: (get issued_at pr),
            revoked_at: (some revoked-at),
            revocation_reason: (some reason) })
        (print { event: "proof-revoked", id: proof-id, at: revoked-at, reason: reason })
        (ok true))
    
    (err ERR-NOT-FOUND)))

(define-read-only (get-subject (proof-id uint))
  (match (map-get? proofs { id: proof-id })
    pr (some (get subject pr))
    none))

(define-read-only (get-purpose (proof-id uint))
  (match (map-get? proofs { id: proof-id })
    pr (some (get purpose pr))
    none))

(define-read-only (get-valid-until (proof-id uint))
  (match (map-get? proofs { id: proof-id })
    pr (some (get valid_until pr))
    none))

(define-read-only (get-revocation (proof-id uint))
  (match (map-get? proofs { id: proof-id })
    pr (some { revoked: (get revoked pr),
               revoked_at: (get revoked_at pr),
               reason: (get revocation_reason pr) })
    none))
