//! Building and signing transactions.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};

use crate::canonical::{self, CanonicalError, Object, Value};
use crate::keys::{KeyError, Signer};

#[derive(Debug, thiserror::Error)]
pub enum TransactionError {
    #[error("namespace is required")]
    MissingNamespace,
    #[error("contract is required")]
    MissingContract,
    #[error("at least one input with a signing key is required")]
    MissingInput,
    /// The node refuses `$tx.$leader` together with `$territoriality`.
    #[error("$tx.$leader cannot be combined with $territoriality: the node refuses the pair")]
    LeaderWithTerritoriality,
    /// A `$stream` in an input or output names a stream id.
    #[error("$stream in {section}[{label:?}] must be a string")]
    StreamNotString {
        /// `$i` or `$o`.
        section: &'static str,
        label: String,
    },
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// A signed transaction, ready to submit.
///
/// `body` is the `$tx` object. `sigs` maps a signer label to a base64
/// signature over the canonical bytes of `body` and NOTHING ELSE -- not the
/// envelope, not a hash of it, not a length-prefixed form.
#[derive(Debug, Clone)]
pub struct Transaction {
    body: Object,
    sigs: Vec<(String, String)>,
    self_sign: bool,
    territoriality: Option<String>,
}

impl Transaction {
    /// The `$tx` object. These are the bytes that get signed.
    pub fn body(&self) -> &Object {
        &self.body
    }

    /// Base64 signatures, in the order their inputs were added.
    pub fn sigs(&self) -> &[(String, String)] {
        &self.sigs
    }

    pub fn is_self_signed(&self) -> bool {
        self.self_sign
    }

    /// `$territoriality`, the node that writes first, if one was set. It is
    /// on the envelope, outside `$tx`, so it is not signed.
    pub fn territoriality(&self) -> Option<&str> {
        self.territoriality.as_deref()
    }

    /// The full envelope, as submitted.
    pub fn envelope(&self) -> Object {
        let mut envelope = Object::new().set("$tx", self.body.clone());
        if self.self_sign {
            envelope = envelope.set("$selfsign", true);
        }
        if let Some(node) = &self.territoriality {
            envelope = envelope.set("$territoriality", node.clone());
        }
        let mut sigs = Object::new();
        for (label, signature) in &self.sigs {
            sigs.insert(label.clone(), signature.clone());
        }
        envelope.set("$sigs", sigs)
    }

    /// The envelope serialised for submission.
    pub fn to_json(&self) -> Result<String, CanonicalError> {
        canonical::to_string(&Value::Object(self.envelope()))
    }

    /// The exact bytes that were signed. The fastest way to diagnose a 1220.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        canonical::to_bytes(&Value::Object(self.body.clone()))
    }

    /// Builds the onboarding transaction for a new identity.
    ///
    /// Two things here are the most common first failure in any port, so
    /// they happen in one place rather than being left to a caller:
    /// `$selfsign` is true and `$sigs` is keyed by the `$i` LABEL rather
    /// than a stream id (there is no stream yet); and `type` is always
    /// present, because the ledger defaults a missing one to `rsa` and then
    /// attempts RSA verification against a base64 post-quantum blob.
    pub fn onboard(signer: &dyn Signer, label: &str) -> Result<Self, TransactionError> {
        let body = Object::new()
            .set("$namespace", "default")
            .set("$contract", "onboard")
            .set(
                "$i",
                Object::new().set(
                    label,
                    Object::new()
                        .set("type", signer.key_type().as_wire())
                        .set("publicKey", signer.public_key()),
                ),
            )
            .set("$o", Object::new());

        let message = canonical::to_bytes(&Value::Object(body.clone()))?;
        let signature = STANDARD.encode(signer.sign(&message)?);

        Ok(Self {
            body,
            sigs: vec![(label.to_owned(), signature)],
            self_sign: true,
            territoriality: None,
        })
    }

    pub fn builder() -> TransactionBuilder<'static> {
        TransactionBuilder::default()
    }
}

/// Builds an ordinary transaction.
///
/// The signature covers `JSON.stringify($tx)`, so keys are written in
/// JavaScript's order: array-index keys first, then insertion order. See
/// [`crate::canonical`].
#[derive(Default)]
pub struct TransactionBuilder<'a> {
    namespace: Option<String>,
    contract: Option<String>,
    entry: Option<String>,
    inputs: Object,
    outputs: Object,
    readonly: Object,
    signers: Vec<(String, &'a dyn Signer)>,
    expire: Option<String>,
    leader: bool,
    territoriality: Option<String>,
}

impl std::fmt::Debug for TransactionBuilder<'_> {
    /// Manual, because a `&dyn Signer` cannot be `Debug` without forcing
    /// every custom signer to implement it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionBuilder")
            .field("namespace", &self.namespace)
            .field("contract", &self.contract)
            .field("entry", &self.entry)
            .field("inputs", &self.inputs.keys())
            .field("outputs", &self.outputs.keys())
            .field("readonly", &self.readonly.keys())
            .field("expire", &self.expire)
            .field("leader", &self.leader)
            .field("territoriality", &self.territoriality)
            .finish()
    }
}

impl<'a> TransactionBuilder<'a> {
    pub fn namespace(mut self, value: impl Into<String>) -> Self {
        self.namespace = Some(value.into());
        self
    }

    pub fn contract(mut self, value: impl Into<String>) -> Self {
        self.contract = Some(value.into());
        self
    }

    /// Sets `$entry`, the contract entry point. Omitted when not set.
    pub fn entry(mut self, value: impl Into<String>) -> Self {
        self.entry = Some(value.into());
        self
    }

    /// Adds an input stream, its signing key and any payload fields.
    pub fn input(self, stream_id: impl Into<String>, signer: &'a dyn Signer) -> Self {
        self.input_with(stream_id, signer, Object::new())
    }

    /// Adds an input stream with payload fields.
    pub fn input_with(
        mut self,
        stream_id: impl Into<String>,
        signer: &'a dyn Signer,
        payload: Object,
    ) -> Self {
        let stream_id = stream_id.into();
        self.inputs.insert(stream_id.clone(), payload);
        match self.signers.iter_mut().find(|(id, _)| *id == stream_id) {
            Some(existing) => existing.1 = signer,
            None => self.signers.push((stream_id, signer)),
        }
        self
    }

    pub fn output(mut self, stream_id: impl Into<String>) -> Self {
        self.outputs.insert(stream_id.into(), Object::new());
        self
    }

    pub fn output_with(mut self, stream_id: impl Into<String>, payload: Object) -> Self {
        self.outputs.insert(stream_id.into(), payload);
        self
    }

    /// Adds a stream to `$r`, the read-only set.
    ///
    /// The contract receives the named streams and can hand values back
    /// with `returnToRemote`. To read a stream without a transaction, a node
    /// also serves `POST /a/stream` (documents by id) and `GET /a/status`.
    pub fn readonly(mut self, label: impl Into<String>, stream_id: impl Into<String>) -> Self {
        self.readonly.insert(label.into(), stream_id.into());
        self
    }

    /// Sets `$tx.$expire`: nodes refuse the transaction after `when`.
    ///
    /// Set it on anything you might retry. With `$expire` set, sending the
    /// same signed transaction again is refused with `Transaction Exists`
    /// instead of running it twice. Written as an ISO 8601 UTC string with
    /// milliseconds, as JavaScript's `toISOString` writes it.
    pub fn expire(mut self, when: SystemTime) -> Self {
        self.expire = Some(iso_utc_millis(when));
        self
    }

    /// Sets `$tx.$leader` to ask for leader mode. It is part of what is
    /// signed.
    pub fn leader(mut self, value: bool) -> Self {
        self.leader = value;
        self
    }

    /// Sets `$territoriality` on the envelope: the node that writes first.
    /// It is outside `$tx`, so it is not signed. The node refuses a
    /// transaction that has both this and `$tx.$leader`, so
    /// [`TransactionBuilder::build`] returns an error for the pair.
    pub fn territoriality(mut self, node: impl Into<String>) -> Self {
        self.territoriality = Some(node.into());
        self
    }

    /// Signs and returns the transaction.
    pub fn build(self) -> Result<Transaction, TransactionError> {
        let namespace = self.namespace.ok_or(TransactionError::MissingNamespace)?;
        let contract = self
            .contract
            .filter(|contract| !contract.is_empty())
            .ok_or(TransactionError::MissingContract)?;
        if self.signers.is_empty() {
            return Err(TransactionError::MissingInput);
        }
        for (section, streams) in [("$i", &self.inputs), ("$o", &self.outputs)] {
            for label in streams.keys() {
                let Some(Value::Object(payload)) = streams.get(label) else {
                    continue;
                };
                if !matches!(
                    payload.get("$stream"),
                    None | Some(Value::Null | Value::String(_))
                ) {
                    return Err(TransactionError::StreamNotString {
                        section,
                        label: label.clone(),
                    });
                }
            }
        }
        // The node tests truthiness, so an empty node id is not "set".
        if self.leader
            && self
                .territoriality
                .as_deref()
                .is_some_and(|t| !t.is_empty())
        {
            return Err(TransactionError::LeaderWithTerritoriality);
        }

        let mut body = Object::new();
        if let Some(entry) = self.entry {
            body.insert("$entry", entry);
        }
        body.insert("$namespace", namespace);
        body.insert("$contract", contract);
        body.insert("$i", self.inputs);
        if !self.outputs.is_empty() {
            body.insert("$o", self.outputs);
        }
        if !self.readonly.is_empty() {
            body.insert("$r", self.readonly);
        }
        if let Some(expire) = self.expire {
            body.insert("$expire", expire);
        }
        if self.leader {
            body.insert("$leader", true);
        }

        let message = canonical::to_bytes(&Value::Object(body.clone()))?;
        let mut sigs = Vec::with_capacity(self.signers.len());
        for (label, signer) in self.signers {
            sigs.push((label, STANDARD.encode(signer.sign(&message)?)));
        }

        Ok(Transaction {
            body,
            sigs,
            self_sign: false,
            territoriality: self.territoriality,
        })
    }
}

/// `when` as `YYYY-MM-DDTHH:MM:SS.mmmZ`, the format of JavaScript's
/// `Date.prototype.toISOString` for years 0 to 9999.
fn iso_utc_millis(when: SystemTime) -> String {
    let millis: i64 = match when.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    };
    let days = millis.div_euclid(86_400_000);
    let ms_of_day = millis.rem_euclid(86_400_000);

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        ms_of_day / 3_600_000,
        ms_of_day / 60_000 % 60,
        ms_of_day / 1000 % 60,
        ms_of_day % 1000
    )
}
