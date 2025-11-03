;; title: consent-record
;; version: 1.0.0
;; summary: Granular consent records with scopes, expiry, and revocation.
;; description: Stores subject pseudonym, scopes, expiries, and signer attestations; supports revocation and audit events.

;; constants
(define-constant ERR-ALREADY-EXISTS u100)
(define-constant ERR-NOT-FOUND u101)
(define-constant ERR-EXPIRED u102)
(define-constant ERR-REVOKED u103)
(define-constant ERR-BAD-ARG u104)
(define-constant MAX-SCOPES u20)

;; data maps
(define-map consents
  (tuple (id uint))
  (tuple (subject (buff 32))
         (scopes (list 20 (string-ascii 32)))
         (expires_at uint)
         (attestation (buff 64))
         (revoked bool)
         (created_at uint)
         (revoked_at (optional uint))
         (revocation_reason (optional (string-ascii 100)))))

;; utilities
(define-private (assert! (condition bool) (err-code uint))
  (if condition (ok true) (err err-code)))

(define-read-only (get-consent (consent-id uint))
  (map-get? consents { id: consent-id }))

(define-read-only (is-active-at (consent-id uint) (at uint))
  (match (map-get? consents { id: consent-id })
    cons
      (let ((revoked (get revoked cons))
            (expires (get expires_at cons)))
        (and (not revoked) (< at expires)))
    false))

(define-public (create-consent
    (consent-id uint)
    (subject (buff 32))
    (scopes (list 20 (string-ascii 32)))
    (expires_at uint)
    (attestation (buff 64))
    (created_at uint))
  (begin
(try! (assert! (> expires_at created_at) ERR-EXPIRED))
(try! (assert! (is-none (map-get? consents { id: consent-id })) ERR-ALREADY-EXISTS))
    (map-set consents { id: consent-id }
      { subject: subject,
        scopes: scopes,
        expires_at: expires_at,
        attestation: attestation,
        revoked: false,
        created_at: created_at,
        revoked_at: none,
        revocation_reason: none })
    (print { event: "consent-created", id: consent-id, at: created_at })
    (ok true)))

(define-public (revoke-consent (consent-id uint) (reason (string-ascii 100)) (revoked_at uint))
  (match (map-get? consents { id: consent-id })
    cons
      (begin
(try! (assert! (not (get revoked cons)) ERR-REVOKED))
        (map-set consents { id: consent-id }
          { subject: (get subject cons),
            scopes: (get scopes cons),
            expires_at: (get expires_at cons),
            attestation: (get attestation cons),
            revoked: true,
            created_at: (get created_at cons),
            revoked_at: (some revoked_at),
            revocation_reason: (some reason) })
        (print { event: "consent-revoked", id: consent-id, at: revoked_at, reason: reason })
        (ok true))
    (err ERR-NOT-FOUND)))

(define-public (append-scope (consent-id uint) (scope (string-ascii 32)) (at uint))
  (match (map-get? consents { id: consent-id })
    cons
      (let ((revoked (get revoked cons))
            (scopes (get scopes cons)))
        (begin
          (try! (assert! (not revoked) ERR-REVOKED))
          (try! (assert! (< (len scopes) MAX-SCOPES) ERR-BAD-ARG))
          (match (as-max-len? (append scopes scope) u20)
            new-scopes
              (begin
                (map-set consents { id: consent-id }
                  { subject: (get subject cons),
                    scopes: new-scopes,
                    expires_at: (get expires_at cons),
                    attestation: (get attestation cons),
                    revoked: revoked,
                    created_at: (get created_at cons),
                    revoked_at: (get revoked_at cons),
                    revocation_reason: (get revocation_reason cons) })
                (print { event: "scope-appended", id: consent-id, scope: scope, at: at })
                (ok true))
            (err ERR-BAD-ARG))))
    (err ERR-NOT-FOUND)))

(define-read-only (get-subject (consent-id uint))
  (match (map-get? consents { id: consent-id })
    cons (some (get subject cons))
    none))

(define-read-only (get-scopes (consent-id uint))
  (match (map-get? consents { id: consent-id })
    cons (some (get scopes cons))
    none))

(define-read-only (get-expires-at (consent-id uint))
  (match (map-get? consents { id: consent-id })
    cons (some (get expires_at cons))
    none))

(define-read-only (get-attestation (consent-id uint))
  (match (map-get? consents { id: consent-id })
    cons (some (get attestation cons))
    none))

(define-read-only (get-revocation (consent-id uint))
  (match (map-get? consents { id: consent-id })
    cons (some { revoked: (get revoked cons),
                 revoked_at: (get revoked_at cons),
                 reason: (get revocation_reason cons) })
    none))
