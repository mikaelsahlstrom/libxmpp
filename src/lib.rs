//! `libxmpp` is a small async XMPP client library built on Tokio.
//!
//! It currently supports connecting to an XMPP server with STARTTLS and
//! SASL authentication, joining and leaving Multi-User Chat (MUC) rooms,
//! sending and receiving group messages, exchanging one-to-one chat
//! messages, sending XEP-0199 pings to keep the connection alive or
//! probe whether it is still usable (and answering pings from others),
//! performing XEP-0030 service discovery to learn the identities,
//! features, and hosted items of remote entities as well as answering
//! such queries from others, negotiating XEP-0198 stream management
//! to acknowledge stanzas in both directions (answering the server's
//! acknowledgement requests and confirming delivery of sent stanzas via
//! [`XmppClient::request_ack`]), and advertising XEP-0115 entity
//! capabilities in outgoing presence while surfacing peers' capabilities
//! as [`XmppEvent::EntityCapabilities`] events, and recognising XEP-0203
//! delayed-delivery information on incoming messages (surfaced as the
//! `delay` field of [`XmppEvent::RoomMessage`] and
//! [`XmppEvent::DirectMessage`]), and querying server-side message
//! archives with [XEP-0313](https://xmpp.org/extensions/xep-0313.html)
//! Message Archive Management ([`XmppClient::mam_query`]), optionally
//! filtered by JID, time range, and — on archives advertising the
//! `#extended` feature — archive UIDs, with RSM paging and archive
//! metadata. Server events are delivered as
//! [`XmppEvent`] values on an [`mpsc::Receiver`] returned from
//! [`XmppClient::new`].
//!
//! # Example
//!
//! ```no_run
//! use xmpp::{XmppClient, XmppEvent};
//!
//! # async fn run() -> Result<(), xmpp::XmppError> {
//! let (mut client, mut events) =
//!     XmppClient::new("user@example.com", "password").await?;
//!
//! client.join_room("room@conference.example.com", "my-nick").await?;
//!
//! while let Some(event) = events.recv().await
//! {
//!     match event
//!     {
//!         XmppEvent::RoomMessage { room, nick, body, .. } =>
//!         {
//!             println!("[{}] {}: {}", room, nick, body);
//!         }
//!         XmppEvent::DirectMessage { from, body, .. } =>
//!         {
//!             println!("{} -> {}", from, body);
//!         }
//!         _ => {}
//!     }
//! }
//!
//! client.close().await;
//! # Ok(())
//! # }
//! ```

use tokio::sync::Notify;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use std::sync::{ Arc, Mutex };
use std::sync::atomic::{ AtomicBool, AtomicU32, Ordering };
use std::collections::{ HashMap, HashSet };
use std::time::Duration;

mod error;
mod tcp_stream;
mod xml_framer;
mod stanza;
mod xmpp;

pub use error::XmppError;
use stanza::Stanza;
use xml_framer::XmlFramer;

/// One in-flight IQ request awaiting a reply.
///
/// Besides the reply channel, each entry carries the source check the reader
/// task must apply before accepting a reply: replies are correlated by stanza
/// `id`, forgeable by any entity that can guess the (predictable) id, so the
/// reply's `from` must be verified against the entity that was actually
/// asked. See [`PendingIqSource`].
pub(crate) struct PendingIq
{
    pub(crate) source: PendingIqSource,
    pub(crate) tx: oneshot::Sender<String>,
}

/// What the reader task must see in an IQ reply's `from` to accept it as the
/// reply to a pending request.
///
/// Replies to requests sent without a `to` (to our own account or the bare
/// server) are legitimately impersonal — the server omits `from` on them —
/// which is why the lenient variant exists; for any other target the reply
/// must be traceable to the entity that was asked.
#[derive(Clone)]
pub(crate) enum PendingIqSource
{
    /// The reply may be impersonal (no `from`), as for queries to our own
    /// account or the bare server; a reply that *does* carry a `from` must
    /// address us (bare comparison). Anything else is a spoofed id.
    Impersonal,
    /// The reply must carry a `from` whose bare part matches this (already
    /// bare) JID — the entity the request was addressed to. A resource part
    /// is tolerated: entities may legitimately reply from the full JID they
    /// were pinged at.
    Bare(String),
    /// The reply must carry a `from` exactly equal to this JID (no resource).
    /// Used for MAM `fin` replies, where the archive is always the bare JID
    /// that was queried and a resource-qualified sender would be a spoof.
    Exact(String),
}

/// Registry of in-flight IQ requests awaiting a reply, keyed by stanza `id`.
///
/// A caller (e.g. [`XmppClient::ping`]) inserts a [`PendingIq`] before
/// sending its request; the background reader task removes and fires its
/// channel, handing over the raw reply stanza XML, when the matching
/// `<iq type='result'>` or `<iq type='error'>` arrives *from the expected
/// source*. Callers that only need to know a reply came (e.g. ping) ignore
/// the payload; those that need the response body (e.g. service discovery)
/// parse it. The lock is only ever held for the brief, non-async
/// insert/remove, so a [`std::sync::Mutex`] is sufficient.
pub(crate) type PendingIqs = Arc<Mutex<HashMap<String, PendingIq>>>;

impl PendingIqSource
{
    /// Whether an IQ reply with this `from` attribute may complete a request
    /// registered with this source, for a client whose own bare JID is
    /// `own_bare`.
    pub(crate) fn accepts(&self, from: Option<&str>, own_bare: &str) -> bool
    {
        return match self
        {
            PendingIqSource::Impersonal =>
                match from
                {
                    None => true,
                    // A from on an impersonal reply is tolerated only when it
                    // addresses us; anything else means the id was spoofed.
                    Some(f) => crate::bare_jid(f) == own_bare,
                },
            PendingIqSource::Bare(expected) =>
            {
                return matches!(from, Some(f) if crate::bare_jid(f) == expected);
            }
            PendingIqSource::Exact(expected) =>
            {
                return matches!(from, Some(f) if f == expected);
            }
        };
    }
}

/// An event emitted by an [`XmppClient`] over its event channel.
///
/// Events cover the lifecycle of the connection itself, MUC room
/// membership and messages, and one-to-one chat messages. Lifecycle
/// events ([`Connecting`](Self::Connecting), [`EstablishingTls`](Self::EstablishingTls),
/// [`Authenticating`](Self::Authenticating), [`Connected`](Self::Connected))
/// are emitted in order during [`XmppClient::new`] and are intended for
/// progress reporting.
#[derive(Debug, Clone)]
pub enum XmppEvent
{
    /// The TCP connection to the server is being established.
    Connecting,
    /// STARTTLS negotiation is in progress.
    EstablishingTls,
    /// SASL authentication is in progress.
    Authenticating,
    /// The XMPP session is fully established and resource-bound.
    Connected,
    /// A MUC room was successfully joined. `members` is the initial
    /// roster delivered by the server when joining.
    RoomJoined { room: String, members: Vec<RoomMember> },
    /// The local user left the named MUC room.
    RoomLeft(String),
    /// Another occupant joined a MUC room the local user is in.
    MemberJoined { room: String, member: RoomMember },
    /// An occupant left a MUC room the local user is in.
    MemberLeft { room: String, nick: String },
    /// A group chat message was received from `nick` in `room`.
    /// `delay` is set when the message carries XEP-0203 delayed-delivery
    /// information (e.g. discussion history replayed on join).
    RoomMessage { room: String, nick: String, body: String, delay: Option<Delay> },
    /// A MUC room's subject was set or changed.
    RoomSubject { room: String, subject: String },
    /// A presence stanza of type `error` was received. `error_type` is
    /// the XMPP error class (e.g. `auth`, `cancel`), `condition` is the
    /// defined condition (e.g. `forbidden`, `not-authorized`), and
    /// `text` is the optional human-readable description.
    PresenceError { from: String, error_type: String, condition: String, text: Option<String> },
    /// A one-to-one chat message was received from `from`. `delay` is
    /// set when the message carries XEP-0203 delayed-delivery information
    /// (e.g. a message stored while this client was offline).
    DirectMessage { from: String, body: String, delay: Option<Delay> },
    /// A presence stanza from `from` advertised XEP-0115 entity capabilities.
    /// `node` and `ver` identify the peer's disco node (`node#ver`), which can
    /// be resolved to its feature set with [`XmppClient::disco_info`]; `hash`
    /// names the algorithm used to build `ver` (e.g. `sha-1`), absent in the
    /// legacy pre-1.4 caps format.
    EntityCapabilities { from: String, node: String, ver: String, hash: Option<String> },
}

/// [XEP-0203](https://xmpp.org/extensions/xep-0203.html) delayed-delivery
/// information attached to a message that was stored and delivered later than it
/// was originally sent — for example MUC discussion history replayed on join, or
/// a one-to-one message stored while the recipient was offline.
///
/// A message carrying no `<delay/>` element produces no `Delay`, so its presence
/// on an event is itself the signal that the message is not "live".
#[derive(Debug, Clone, PartialEq)]
pub struct Delay
{
    /// The time the message was originally sent, formatted per XEP-0082 (e.g.
    /// `2025-01-01T12:00:00Z`). Required by the specification, but optional here
    /// so a malformed `<delay/>` still yields the rest of its fields.
    pub stamp: Option<String>,
    /// The JID of the entity that applied the delay (the MUC or the sending
    /// user's server), when the server includes it.
    pub from: Option<String>,
    /// An optional human-readable description of the reason for the delay.
    pub reason: Option<String>,
}

impl From<stanza::delay::Delay> for Delay
{
    fn from(delay: stanza::delay::Delay) -> Self
    {
        // Treat an empty reason (e.g. `<delay .../>` with no text) as absent so
        // callers do not have to distinguish `Some("")` from `None`.
        let reason = delay.reason.filter(|r| !r.is_empty());
        return Delay { stamp: delay.stamp, from: delay.from, reason };
    }
}

/// Filters and paging options for a [XEP-0313](https://xmpp.org/extensions/xep-0313.html)
/// archive query, passed to [`XmppClient::mam_query`].
///
/// All fields are optional; an all-default value queries the whole archive.
/// The `with`, `start`, and `end` fields must be supported by every server;
/// the remaining filters and paging options require the archive to advertise
/// the `urn:xmpp:mam:2#extended` feature (see
/// [`XmppClient::mam_supported`] and [`MamSupport::extended`]), and
/// `include_groupchat` requires `urn:xmpp:mam:2#groupchat-field`.
#[derive(Debug, Clone, Default)]
pub struct MamQueryParams
{
    /// Return only messages to or from this JID (the `with` form field).
    /// For a user archive, a bare JID matches messages to or from any
    /// resource of that account.
    pub with: Option<String>,
    /// Return only messages sent at or after this
    /// [XEP-0082](https://xmpp.org/extensions/xep-0082.html) timestamp
    /// (the `start` form field, e.g. `2010-06-07T00:00:00Z`).
    pub start: Option<String>,
    /// Return only messages sent at or before this XEP-0082 timestamp
    /// (the `end` form field).
    pub end: Option<String>,
    /// Return only messages after this archive UID (the `after-id` form
    /// field, `#extended`). The server answers with an error when the UID
    /// is unknown.
    pub after_id: Option<String>,
    /// Return only messages before this archive UID (the `before-id` form
    /// field, `#extended`). The server answers with an error when the UID
    /// is unknown.
    pub before_id: Option<String>,
    /// Return the messages with these archive UIDs (the `ids` form field,
    /// `#extended`).
    pub ids: Vec<String>,
    /// Whether groupchat messages included in a user archive should appear in
    /// the results (the `include-groupchat` form field). `None` omits the
    /// field, leaving the behaviour up to the server.
    pub include_groupchat: Option<bool>,
    /// How to limit and page the results ([XEP-0059](https://xmpp.org/extensions/xep-0059.html)
    /// Result Set Management). `None` asks for everything at once, subject to
    /// whatever limit the server enforces.
    pub page: Option<MamPage>,
    /// Deliver the page in reverse chronological order (`<flip-page/>`,
    /// `#extended`). This changes the transmission order only, never which
    /// messages are returned.
    pub flip_page: bool,
    /// A pubsub node to query instead of a message archive. Reserved by
    /// XEP-0313 for [XEP-0442](https://xmpp.org/extensions/xep-0442.html)
    /// pubsub archives; rarely used.
    pub node: Option<String>,
}

/// A [XEP-0059](https://xmpp.org/extensions/xep-0059.html) page request for a
/// MAM query: how many results to return, and where they start or end.
#[derive(Debug, Clone, Default)]
pub struct MamPage
{
    /// The maximum number of results to return in one page (`<max/>`).
    pub max: Option<u32>,
    /// Return results strictly after this archive UID (`<after/>`). The
    /// server answers with an error when the UID is unknown. Combine with
    /// [`MamQueryParams::flip_page`] to page forward through an archive.
    pub after: Option<String>,
    /// Return results before this archive UID (`<before>uid</before>`), or
    /// the page at the very end of the result set when [`MamPageBefore::LastPage`]
    /// (`<before/>`), which yields the most recent messages.
    pub before: Option<MamPageBefore>,
}

/// What `<before/>` requests in RSM paging.
#[derive(Debug, Clone)]
pub enum MamPageBefore
{
    /// The page at the end of the result set, i.e. the most recent messages.
    LastPage,
    /// Results strictly before this archive UID.
    Id(String),
}

/// Which [XEP-0313](https://xmpp.org/extensions/xep-0313.html) features an
/// entity advertised via service discovery, as reported by
/// [`XmppClient::mam_supported`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MamSupport
{
    /// The entity hosts archives and answers `urn:xmpp:mam:2` queries.
    pub basic: bool,
    /// The entity also advertises `urn:xmpp:mam:2#extended`, required for the
    /// `before_id`/`after_id`/`ids` filters, flipped pages, and metadata
    /// queries.
    pub extended: bool,
}

/// One archived message delivered by [`XmppClient::mam_query`].
///
/// This wraps the archive result: `id` is the archive UID the server assigned
/// when storing the message (what pausing and paging refer to), while the
/// remaining fields describe the original message it holds. `delay` is the
/// archival timestamp from the `forwarded` wrapper (XEP-0203) — the time the
/// message was originally sent or received, which is how archived messages
/// are ordered.
#[derive(Debug, Clone)]
pub struct MamArchivedMessage
{
    /// The archive UID (`result@id`), unique within the archive.
    pub id: String,
    /// The `queryid` echoed by the server, matching any open queries.
    pub queryid: Option<String>,
    /// The JID of the archive (`message@from`), e.g. the user's bare JID or a
    /// MUC room.
    pub archive: Option<String>,
    /// The sender of the archived message. For MUC archives this is the
    /// occupant JID (`room@service/nick`).
    pub from: Option<String>,
    /// The recipient of an archived outgoing message, when recorded.
    pub to: Option<String>,
    /// The original stanza `id` of the archived message, when present.
    pub message_id: Option<String>,
    /// The archived message's type (`chat` for a user archive's one-to-one
    /// messages, `groupchat` for MUC messages).
    pub message_type: Option<String>,
    /// The archived message body.
    ///
    /// When the archived message carries several `<body/>` language
    /// alternatives (RFC 6121 §8.5.2.2.1), this is the one with no specific
    /// `xml:lang` (the sender's default), or the first alternative if the
    /// sender always tags a language. All alternatives remain parsed on the
    /// underlying stanza, so nothing multilingual is silently dropped.
    pub body: Option<String>,
    /// The archived message's subject (relevant for MUC subject changes);
    /// selected like [`body`](Self::body) when several language alternatives
    /// are present.
    pub subject: Option<String>,
    /// When the message was originally sent or received, from the XEP-0203
    /// delay in the forwarded wrapper.
    pub delay: Option<Delay>,
    /// The XEP-0359 stanza ID stamped on the archived message, when present.
    /// Mutually consistent with `id` but is not itself the archive UID.
    pub stanza_id: Option<MamStanzaId>,
}

/// A XEP-0359 stanza ID attached to an archived message.
#[derive(Debug, Clone, PartialEq)]
pub struct MamStanzaId
{
    /// The JID of the archive the message is stored under.
    pub by: Option<String>,
    /// The server-assigned stanza ID.
    pub id: Option<String>,
}

impl From<stanza::mam::MamResultMessage> for MamArchivedMessage
{
    fn from(parsed: stanza::mam::MamResultMessage) -> Self
    {
        let stanza::mam::MamResultMessage { from: archive, to: _, result } = parsed;
        let stanza::mam::MamResult { queryid, id, forwarded, xmlns: _ } = result;
        let stanza::mam::MamForwarded { delay, message } = forwarded;
        let message = message.as_ref();
        return MamArchivedMessage
        {
            id,
            queryid,
            archive,
            from: message.and_then(|m| m.from.clone()),
            to: message.and_then(|m| m.to.clone()),
            message_id: message.and_then(|m| m.id.clone()),
            message_type: message.and_then(|m| m.message_type.clone()),
            body: message.and_then(|m| select_language_text(&m.body)),
            subject: message.and_then(|m| select_language_text(&m.subject)),
            delay: delay.map(Into::into),
            stanza_id: message.and_then(|m| m.stanza_id.clone())
                .map(|s| MamStanzaId { by: s.by, id: s.id }),
        };
    }
}

/// Select the text of a possibly repeated `<body/>`/`<subject/>` sequence
/// (RFC 6121 §8.5.2.2.1) when no user language preference is known: prefer
/// the version with no specific `xml:lang` (the sender's default), falling
/// back to the first alternative.
fn select_language_text(texts: &[stanza::mam::MamText]) -> Option<String>
{
    return texts.iter()
        .find(|t| t.lang.is_none())
        .or_else(|| texts.first())
        .map(|t| t.text.clone());
}

/// The final reply to a [`XmppClient::mam_query`], summarising the returned
/// page and whether more pages remain.
#[derive(Debug, Clone)]
pub struct MamFin
{
    /// `true` when this page reached the end of the result set and no
    /// further paging is needed.
    pub complete: bool,
    /// Whether the server considers these results stable. `Some(false)`
    /// means the results may change (e.g. a clustered store still catching
    /// up) and should not be cached long-term; `None` means stable.
    pub stable: Option<bool>,
    /// The archive UID of the first message in the page.
    pub first_id: Option<String>,
    /// The first message's index within the full result set, when the server
    /// provides it.
    pub first_index: Option<u32>,
    /// The archive UID of the last message in the page.
    pub last_id: Option<String>,
    /// The total number of messages matching the query, when the server
    /// provides it.
    pub count: Option<u32>,
}

impl From<stanza::mam::MamFin> for MamFin
{
    fn from(fin: stanza::mam::MamFin) -> Self
    {
        let set = fin.set.as_ref();
        return MamFin
        {
            complete: fin.complete,
            stable: fin.stable,
            first_id: set.and_then(|s| s.first.as_ref()).and_then(|f| f.id.clone()),
            first_index: set.and_then(|s| s.first.as_ref()).and_then(|f| f.index),
            last_id: set.and_then(|s| s.last.clone()),
            count: set.and_then(|s| s.count),
        };
    }
}

/// One query form field an archive reports as supported, from
/// [`XmppClient::mam_supported_fields`].
#[derive(Debug, Clone)]
pub struct MamFormField
{
    /// The field's variable name (e.g. `with`, `start`, or a Clark-notation
    /// extension field).
    pub var: String,
    /// The [XEP-0004](https://xmpp.org/extensions/xep-0004.html) field type
    /// (e.g. `jid-single`, `text-single`, `list-multi`).
    pub kind: Option<String>,
    /// Default or example values the field carried.
    pub values: Vec<String>,
}

impl From<stanza::mam::MamFormField> for MamFormField
{
    fn from(field: stanza::mam::MamFormField) -> Self
    {
        return Self
        {
            var: field.var,
            kind: field.field_type,
            values: field.values,
        };
    }
}

/// Metadata of an archive's extent, from [`XmppClient::mam_metadata`].
///
/// For an empty archive both ends are `None`.
#[derive(Debug, Clone)]
pub struct MamArchiveMetadata
{
    /// The oldest message in the archive.
    pub start: Option<MamArchiveRange>,
    /// The newest message in the archive.
    pub end: Option<MamArchiveRange>,
}

/// One end (`start` or `end`) of a [`MamArchiveMetadata`].
#[derive(Debug, Clone)]
pub struct MamArchiveRange
{
    /// The archive UID of the message.
    pub id: Option<String>,
    /// Its [XEP-0082](https://xmpp.org/extensions/xep-0082.html) timestamp.
    pub timestamp: Option<String>,
}

impl From<stanza::mam::MamMetadata> for MamArchiveMetadata
{
    fn from(metadata: stanza::mam::MamMetadata) -> Self
    {
        return Self
        {
            start: metadata.start.map(Into::into),
            end: metadata.end.map(Into::into),
        };
    }
}

impl From<stanza::mam::MamMetadataItem> for MamArchiveRange
{
    fn from(item: stanza::mam::MamMetadataItem) -> Self
    {
        return Self
        {
            id: item.id,
            timestamp: item.timestamp,
        };
    }
}

/// The handle returned by [`XmppClient::mam_query`], yielding the archive
/// results for that query and its final summary.
///
/// Results arrive on a dedicated stream rather than the main event channel so
/// a full page is never interleaved with, or lost among, unrelated events.
/// The typical loop is to drain [`next_message`](Self::next_message) until it
/// returns `None` and then take [`finish`](Self::finish):
///
/// ```no_run
/// # use std::time::Duration;
/// # use xmpp::{XmppClient, MamQueryParams, MamPage};
/// # async fn run(client: &mut XmppClient) -> Result<(), xmpp::XmppError> {
/// let mut query = client.mam_query(
///     None,
///     MamQueryParams
///     {
///         with: Some("juliet@capulet.lit".to_string()),
///         page: Some(MamPage { max: Some(50), ..Default::default() }),
///         ..Default::default()
///     },
/// ).await?;
///
/// while let Some(message) = query.next_message().await
/// {
///     if let Some(body) = message.body
///     {
///         println!("{}: {}", message.id, body);
///     }
/// }
///
/// let fin = query.finish(Duration::from_secs(30)).await?;
/// println!("complete={}", fin.complete);
/// # Ok(())
/// # }
/// ```
///
/// Dropping the handle detaches the caller from the query: the open query is
/// retired when the next result (or the closing reply) arrives, and further
/// results are disregarded.
pub struct MamQueryHandle
{
    queryid: String,
    results: mpsc::UnboundedReceiver<MamArchivedMessage>,
    fin: Option<oneshot::Receiver<String>>,
}

impl MamQueryHandle
{
    /// The query id (`queryid`) identifying this query's results. It equals
    /// the id of the query IQ.
    pub fn queryid(&self) -> &str
    {
        return &self.queryid;
    }

    /// The next archived message, or `None` once the result stream is closed
    /// (the server sent the closing reply, or the query failed — see
    /// [`finish`](Self::finish) for which).
    pub async fn next_message(&mut self) -> Option<MamArchivedMessage>
    {
        return self.results.recv().await;
    }

    /// Wait for the closing `<iq>` reply and return the page summary.
    ///
    /// This does not consume the results already delivered (they stay
    /// available via [`next_message`](Self::next_message)), but it can only
    /// succeed once: a successful call consumes the closing reply, and any
    /// further call reports the query as already finished.
    ///
    /// A call that times out is different: it does not abandon the query, so
    /// `finish` may simply be called again with the same or a longer deadline
    /// — useful when a slow archive eventually produces the closing reply.
    ///
    /// Returns [`XmppError::Protocol`] if the archive replied with an IQ
    /// error (e.g. `item-not-found` for an unknown UID in an extended
    /// filter, or `forbidden` for an archive this account may not read),
    /// [`XmppError::Timeout`] if no reply arrives within `timeout`, or
    /// [`XmppError::Disconnected`] if the connection drops while waiting.
    /// An error reply is consumed like a success: after an IQ error the
    /// query is finished and further calls report it as already finished.
    pub async fn finish(&mut self, timeout: Duration) -> Result<MamFin, XmppError>
    {
        if self.fin.is_none()
        {
            return Err(XmppError::Protocol("MAM query already finished".to_string()));
        }

        // Wait on the receiver without consuming it: a timeout must not
        // strand the query, so the receiver stays in place and this call can
        // be retried (with the late reply still deliverable once it arrives).
        let reply = match tokio::time::timeout(timeout, self.fin.as_mut().unwrap()).await
        {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => return Err(XmppError::Disconnected),
            Err(_) => return Err(XmppError::Timeout("MAM query did not complete".to_string())),
        };

        // A reply (result or error) was handed over: consume the receiver so
        // a second call reports the query as already finished.
        self.fin = None;

        let result = stanza::mam::MamFinResult::from_xml(&reply).map_err(XmppError::Parse)?;
        if result.iq_type == "error"
        {
            return Err(iq_error("mam", "error"));
        }
        let fin = result.fin.ok_or_else(|| iq_error("mam", &result.iq_type))?;

        return Ok(fin.into());
    }
}

/// The sending half of one open MAM query: the source check for its results
/// (§8.2) and the channel they are delivered on.
pub(crate) struct MamQuerySink
{
    /// The exact JID results must come from: the bare JID of the archive that
    /// was queried. A `from` with a resource (e.g. a MUC-reflected stanza from
    /// `room@service/nick`) or any other JID does not match and must be
    /// disregarded.
    pub(crate) archive: String,
    /// Whether the query targeted the implicit own archive (`to = None`),
    /// whose results are sent impersonally and may therefore omit `from`.
    /// Results for any explicitly queried archive must carry a `from`.
    pub(crate) own_archive: bool,
    pub(crate) tx: mpsc::UnboundedSender<MamArchivedMessage>,
}

/// Registry of open MAM archive queries, keyed by the queryid (which equals
/// the query IQ's stanza id, so the reader task can close a query's stream
/// when the matching reply arrives).
pub(crate) type PendingMamQueries = Arc<Mutex<HashMap<String, MamQuerySink>>>;

/// Return the bare part of a JID: everything before the `/resource` suffix.
pub(crate) fn bare_jid(jid: &str) -> &str
{
    return jid.split('/').next().unwrap_or(jid);
}

/// A participant in a Multi-User Chat room.
///
/// The `affiliation` and `role` fields use the values defined by
/// [XEP-0045](https://xmpp.org/extensions/xep-0045.html) (e.g.
/// affiliation `owner`/`admin`/`member`/`none`, role
/// `moderator`/`participant`/`visitor`/`none`).
#[derive(Debug, Clone)]
pub struct RoomMember
{
    /// The participant's real JID, when the room is non-anonymous and
    /// the local user is permitted to see it.
    pub jid: Option<String>,
    /// The participant's in-room nickname.
    pub nick: String,
    /// MUC affiliation (e.g. `owner`, `admin`, `member`, `none`).
    pub affiliation: String,
    /// MUC role (e.g. `moderator`, `participant`, `visitor`, `none`).
    pub role: String,
    /// Optional presence `show` value (`away`, `chat`, `dnd`, `xa`).
    pub show: Option<String>,
    /// Optional human-readable presence status text.
    pub status: Option<String>,
}

/// An identity advertised by an entity in reply to a service discovery info
/// query, as defined by [XEP-0030](https://xmpp.org/extensions/xep-0030.html).
///
/// For example, a conference service typically reports category `conference`
/// with type `text`; a server reports category `server` with type `im`.
#[derive(Debug, Clone)]
pub struct DiscoIdentity
{
    /// The identity category (e.g. `server`, `conference`, `client`).
    pub category: String,
    /// The identity type within the category.
    pub kind: String,
    /// An optional human-readable name for the identity.
    pub name: Option<String>,
}

/// The result of a service discovery info query: the identities and feature
/// namespaces an entity advertises.
#[derive(Debug, Clone)]
pub struct DiscoInfo
{
    /// The identities reported by the entity.
    pub identities: Vec<DiscoIdentity>,
    /// The feature namespaces (`var` values) the entity supports, e.g.
    /// `urn:xmpp:ping` or `http://jabber.org/protocol/muc`.
    pub features: Vec<String>,
}

impl DiscoInfo
{
    /// Returns `true` if the entity advertised the given feature namespace.
    pub fn has_feature(&self, var: &str) -> bool
    {
        return self.features.iter().any(|f| f == var);
    }
}

/// An item hosted by an entity, as returned by a service discovery items
/// query (e.g. a chat room on a conference service).
#[derive(Debug, Clone)]
pub struct DiscoItem
{
    /// The JID of the item.
    pub jid: String,
    /// An optional human-readable name for the item.
    pub name: Option<String>,
    /// An optional node, used when the item is a node of `jid` rather than a
    /// distinct entity.
    pub node: Option<String>,
}

/// Build the error returned when a service discovery query is answered with an
/// IQ error (or any reply lacking the expected `<query>` payload).
fn iq_error(query: &str, iq_type: &str) -> XmppError
{
    return XmppError::Protocol(format!("{} query returned iq type '{}'", query, iq_type));
}

/// Build the available-presence stanza advertising the current XEP-0115 entity
/// capabilities: the configured caps `node` paired with the `ver` hash of the
/// disco info the client currently advertises. Recomputed on demand so it always
/// reflects the latest `set_disco_*`/`set_caps_node` configuration.
fn build_caps_presence(disco: &LocalDiscoState) -> stanza::caps::CapsPresence
{
    let disco = disco.lock().unwrap();
    let ver = stanza::caps::compute_ver(&disco.info);
    return stanza::caps::CapsPresence::new(disco.caps_node.clone(), ver);
}

/// The identities, features, and items this client advertises when answering
/// incoming XEP-0030 service discovery queries from other entities.
///
/// Held behind a [`Mutex`] so it can be reconfigured at runtime (e.g. with
/// [`XmppClient::set_disco_info`]) while the background reader task reads it to
/// build replies.
#[derive(Debug, Clone)]
pub(crate) struct LocalDisco
{
    pub(crate) info: DiscoInfo,
    pub(crate) items: Vec<DiscoItem>,
    /// The URI identifying this client's software, advertised as the `node` of
    /// the XEP-0115 entity-capabilities `<c/>` element. The `ver` half of the
    /// caps node is derived from `info`.
    pub(crate) caps_node: String,
}

/// Default XEP-0115 caps node: the library's project homepage, identifying the
/// software behind the advertised capabilities.
pub(crate) const DEFAULT_CAPS_NODE: &str = "https://github.com/mikaelsahlstrom/libxmpp";

impl Default for LocalDisco
{
    fn default() -> Self
    {
        // Advertise the one identity and the features we actually answer here:
        // the two service-discovery namespaces, XEP-0199 ping and XEP-0115
        // entity capabilities. Callers can replace these via the `set_disco_*`
        // methods on [`XmppClient`].
        return LocalDisco
        {
            info: DiscoInfo
            {
                identities: vec![DiscoIdentity
                {
                    category: "client".to_string(),
                    // Default kind to bot. Should be set to a better value
                    // by the calling client by setting a new [`DiscoInfo`].
                    kind: "bot".to_string(),
                    name: Some("libxmpp".to_string()),
                }],
                features: vec![
                    "http://jabber.org/protocol/caps".to_string(),
                    "http://jabber.org/protocol/disco#info".to_string(),
                    "http://jabber.org/protocol/disco#items".to_string(),
                    "urn:xmpp:ping".to_string(),
                ],
            },
            items: Vec::new(),
            caps_node: DEFAULT_CAPS_NODE.to_string(),
        };
    }
}

/// Shared handle to the [`LocalDisco`] advertised by a client. Cloned into the
/// background reader task so it can answer incoming queries.
pub(crate) type LocalDiscoState = Arc<Mutex<LocalDisco>>;

/// Shared handle to the connection's write half. Both the public client methods
/// and the background reader task (when auto-replying to incoming IQs) send
/// through it, so it is guarded by an async [`tokio::sync::Mutex`].
pub(crate) type SharedWriter = Arc<tokio::sync::Mutex<tcp_stream::TcpWriter>>;

/// Shared [XEP-0198](https://xmpp.org/extensions/xep-0198.html) stream-management
/// state.
///
/// Created disabled and flipped on by [`enable`](Self::enable) once the server
/// confirms with `<enabled/>`. Once enabled, the reader task counts every
/// inbound stanza it handles ([`record_inbound`](Self::record_inbound)) so it
/// can answer the server's `<r/>` acknowledgement requests, and every outbound
/// stanza is counted ([`record_outbound`](Self::record_outbound)) so a caller
/// can tell how many of its stanzas the server has acknowledged in an incoming
/// `<a h='N'/>`. All counters are 32-bit and wrap at 2^32, matching the `h`
/// value defined by the XEP.
///
/// The counters are plain atomics rather than a lock because each update is a
/// single fetch-add or store; `acked` is notified whenever a server ack lands so
/// [`XmppClient::request_ack`] can wake.
pub(crate) struct SmState
{
    enabled: AtomicBool,
    inbound: AtomicU32,
    outbound: AtomicU32,
    last_ack: AtomicU32,
    /// Notified on every incoming `<a/>`, waking any [`XmppClient::request_ack`]
    /// awaiting confirmation.
    pub(crate) acked: Notify,
}

impl SmState
{
    pub(crate) fn new() -> Self
    {
        return Self
        {
            enabled: AtomicBool::new(false),
            inbound: AtomicU32::new(0),
            outbound: AtomicU32::new(0),
            last_ack: AtomicU32::new(0),
            acked: Notify::new(),
        };
    }

    pub(crate) fn enable(&self)
    {
        self.enabled.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_enabled(&self) -> bool
    {
        return self.enabled.load(Ordering::SeqCst);
    }

    /// Count one handled inbound stanza.
    pub(crate) fn record_inbound(&self)
    {
        self.inbound.fetch_add(1, Ordering::SeqCst);
    }

    /// The number of inbound stanzas handled so far, as reported in our `<a/>`.
    pub(crate) fn inbound_count(&self) -> u32
    {
        return self.inbound.load(Ordering::SeqCst);
    }

    /// Count one outbound stanza put on the wire.
    pub(crate) fn record_outbound(&self)
    {
        self.outbound.fetch_add(1, Ordering::SeqCst);
    }

    /// The number of outbound stanzas we have sent so far.
    pub(crate) fn outbound_count(&self) -> u32
    {
        return self.outbound.load(Ordering::SeqCst);
    }

    /// Record the `h` from an incoming `<a/>` and wake any ack waiter.
    pub(crate) fn record_ack(&self, h: u32)
    {
        self.last_ack.store(h, Ordering::SeqCst);
        self.acked.notify_waiters();
    }

    /// The highest stanza count the server has acknowledged.
    pub(crate) fn last_ack(&self) -> u32
    {
        return self.last_ack.load(Ordering::SeqCst);
    }
}

/// Shared handle to the connection's [`SmState`]. Cloned into the reader task so
/// it can count inbound stanzas and answer `<r/>` acknowledgement requests.
pub(crate) type SharedSmState = Arc<SmState>;

/// Returns `true` once `acked` (the count the server has acknowledged) has
/// reached `target` (the outbound count at the time `<r/>` was sent), accounting
/// for the 32-bit wraparound of the stream-management counter.
fn ack_reached(acked: u32, target: u32) -> bool
{
    // Treat `acked` as having reached `target` when it is equal to or ahead of
    // it in modular arithmetic: the forward distance from `target` to `acked` is
    // in the near half of the 32-bit space.
    return acked.wrapping_sub(target) <= u32::MAX / 2;
}

/// An asynchronous XMPP client.
///
/// An `XmppClient` owns the TCP/TLS connection, the background reader
/// task that parses incoming stanzas, and the writer used to send
/// outgoing stanzas. Construct one with [`XmppClient::new`], drive it
/// by reading from the [`mpsc::Receiver`] it returns, and shut it down
/// cleanly with [`XmppClient::close`].
pub struct XmppClient
{
    shutdown: Arc<Notify>,
    task: JoinHandle<()>,
    writer: SharedWriter,
    bound_jid: String,
    pending_iqs: PendingIqs,
    next_iq_id: u64,
    local_disco: LocalDiscoState,
    sm_state: SharedSmState,
    mam_queries: PendingMamQueries,
}

impl XmppClient
{
    /// Connect to an XMPP server and authenticate.
    ///
    /// `jid` is the bare or full JID of the account (e.g.
    /// `user@example.com`); the domain part is used to locate the
    /// server. `password` is the account password used during SASL
    /// authentication.
    ///
    /// On success this returns the connected client together with a
    /// receiver of [`XmppEvent`]s. The receiver must be drained for the
    /// client to make progress; if it is dropped, server events will
    /// be discarded. The lifecycle events
    /// [`Connecting`](XmppEvent::Connecting),
    /// [`EstablishingTls`](XmppEvent::EstablishingTls),
    /// [`Authenticating`](XmppEvent::Authenticating) and
    /// [`Connected`](XmppEvent::Connected) are sent on the channel as
    /// the connection progresses.
    ///
    /// Returns `Err` with a human-readable description if the TCP
    /// connection, TLS upgrade, SASL authentication, or resource
    /// binding fails.
    pub async fn new(jid: &str, password: &str) -> Result<(Self, mpsc::Receiver<XmppEvent>), XmppError>
    {
        let (event_tx, event_rx) = mpsc::channel(32);

        // Setup TCP connection, TLS, SASL authentication, and (if offered)
        // XEP-0198 stream management.
        let (bound_jid, tcp, sm_enabled) = xmpp::setup_connection(&event_tx, jid, password).await?;

        // We now have a working xmpp connection, split and spawn reader loop.
        let (mut reader, mut writer) = tcp.split()?;

        // Once management is on, both sides count stanzas from this point;
        // enable before sending anything so the very first stanza is counted.
        let sm_state: SharedSmState = Arc::new(SmState::new());
        if sm_enabled
        {
            sm_state.enable();
        }

        let local_disco: LocalDiscoState = Arc::new(Mutex::new(LocalDisco::default()));

        // Broadcast initial available presence so the server routes incoming
        // directed messages (e.g. one-to-one chats) to this resource. The
        // presence advertises this client's XEP-0115 entity capabilities so
        // peers can cache its disco info by `node`/`ver` instead of querying it.
        writer.write(&build_caps_presence(&local_disco).as_bytes()).await?;
        if sm_state.is_enabled()
        {
            sm_state.record_outbound();
        }

        // Share the write half with the reader task so it can auto-reply to
        // incoming IQ queries (e.g. service discovery) without round-tripping
        // through the owning client.
        let writer: SharedWriter = Arc::new(tokio::sync::Mutex::new(writer));
        let writer_loop = writer.clone();

        let shutdown = Arc::new(Notify::new());
        let shutdown_clone = shutdown.clone();
        let event_tx_loop = event_tx.clone();

        let pending_iqs: PendingIqs = Arc::new(Mutex::new(HashMap::new()));
        let pending_iqs_loop = pending_iqs.clone();

        let local_disco_loop = local_disco.clone();

        let sm_state_loop = sm_state.clone();

        let mam_queries: PendingMamQueries = Arc::new(Mutex::new(HashMap::new()));
        let mam_queries_loop = mam_queries.clone();

        // The reader task validates IQ reply sources; replies from our own
        // account arrive impersonally, so it needs our bare JID for that.
        let own_bare = bare_jid(&bound_jid).to_string();

        let task = tokio::spawn(async move
        {
            let mut framer = XmlFramer::new_opened();
            let mut pending_joins: HashMap<String, Vec<RoomMember>> = HashMap::new();
            let mut pending_messages: HashMap<String, Vec<XmppEvent>> = HashMap::new();
            let mut joined_rooms: HashSet<String> = HashSet::new();

            loop
            {
                // Parse all data on the framer and process stanzas.
                while let Some(stanza_xml) = framer.try_next()
                {
                    log::debug!("Received stanza: {}", stanza_xml);
                    xmpp::process_stanza(&stanza_xml, &event_tx_loop, &mut pending_joins, &mut pending_messages, &mut joined_rooms, &pending_iqs_loop, &writer_loop, &local_disco_loop, &sm_state_loop, &mam_queries_loop, &own_bare).await;
                }

                // Collect data.
                tokio::select!
                {
                    result = reader.read() =>
                    {
                        match result
                        {
                            Ok(data) =>
                            {
                                framer.feed(&data);
                            }
                            Err(e) =>
                            {
                                log::error!("Read error: {}", e);
                                break;
                            }
                        }
                    }
                    _ = shutdown_clone.notified() =>
                    {
                        break;
                    }
                }
            }

            // The connection is gone: release everything still waiting on it.
            // Dropping the registered senders closes each MAM query's result
            // channel once its buffered results drain (so a next_message()
            // drain loop yields None), and makes finish() and request_iq
            // waiters report Disconnected instead of hanging or burning
            // through their timeout.
            xmpp::release_pending(&pending_iqs_loop, &mam_queries_loop);
        });

        let _ = event_tx.send(XmppEvent::Connected).await;

        return Ok((Self { shutdown, task, writer, bound_jid, pending_iqs, next_iq_id: 0, local_disco, sm_state, mam_queries }, event_rx));
    }

    /// Return the full JID assigned to this session by the server,
    /// including the resource bound during connection.
    pub fn get_jid(&self) -> &str
    {
        return &self.bound_jid;
    }

    /// Join a MUC room.
    ///
    /// `room_jid` is the bare JID of the room (e.g.
    /// `room@conference.example.com`) and `nick` is the nickname to
    /// use inside the room. When the server accepts the join, a
    /// [`RoomJoined`](XmppEvent::RoomJoined) event is delivered with
    /// the initial roster.
    pub async fn join_room(&mut self, room_jid: &str, nick: &str) -> Result<(), XmppError>
    {
        let presence = stanza::muc::MucJoinPresence::new(room_jid.to_string(), nick.to_string());
        return self.send_stanza(&presence.as_bytes()).await;
    }

    /// Leave a MUC room previously joined as `nick`.
    ///
    /// On success a [`RoomLeft`](XmppEvent::RoomLeft) event is emitted
    /// once the server confirms the departure.
    pub async fn leave_room(&mut self, room_jid: &str, nick: &str) -> Result<(), XmppError>
    {
        let presence = stanza::muc::MucLeavePresence::new(room_jid.to_string(), nick.to_string());
        return self.send_stanza(&presence.as_bytes()).await;
    }

    /// Send a group chat message to a MUC room.
    ///
    /// `room_jid` is the bare JID of the room. The local user must
    /// already have joined the room.
    pub async fn send_room_message(&mut self, room_jid: &str, body: &str) -> Result<(), XmppError>
    {
        let msg = stanza::muc::MucGroupMessage::new(room_jid.to_string(), body.to_string());
        return self.send_stanza(&msg.as_bytes()).await;
    }

    /// Send a one-to-one chat message.
    ///
    /// `to` is the recipient's bare or full JID. Replies will arrive
    /// as [`DirectMessage`](XmppEvent::DirectMessage) events.
    pub async fn send_message(&mut self, to: &str, body: &str) -> Result<(), XmppError>
    {
        let msg = stanza::chat::ChatMessage::new(to.to_string(), body.to_string());
        return self.send_stanza(&msg.as_bytes()).await;
    }

    /// Send an [XEP-0199](https://xmpp.org/extensions/xep-0199.html) ping and
    /// wait for the reply, returning the round-trip time.
    ///
    /// When `to` is `None` the ping targets the user's own server, which is the
    /// usual choice for a keep-alive (defeating NAT/proxy idle timeouts) or for
    /// probing whether the connection is still usable. Pass `Some(jid)` to ping
    /// another entity instead.
    ///
    /// Any reply resolves the call successfully, including an error such as
    /// `service-unavailable`: a reply of any kind proves the peer is reachable.
    /// Returns [`XmppError::Timeout`] if no reply arrives within `timeout`, or
    /// [`XmppError::Disconnected`] if the connection drops while waiting.
    pub async fn ping(&mut self, to: Option<&str>, timeout: Duration) -> Result<Duration, XmppError>
    {
        let id = self.next_iq_id("ping");
        let request = stanza::ping::PingRequest::new(id.clone(), to.map(|s| s.to_string()));

        let start = std::time::Instant::now();
        // Any reply (result or error) proves the peer is reachable; the body is
        // irrelevant for a ping, so the reply XML is discarded.
        self.request_iq(&id, &request, to, timeout).await?;
        return Ok(start.elapsed());
    }

    /// Send an [XEP-0030](https://xmpp.org/extensions/xep-0030.html) service
    /// discovery **info** query and wait for the reply.
    ///
    /// The reply describes the target entity: the [`DiscoIdentity`] values it
    /// advertises and the feature namespaces it supports. When `to` is `None`
    /// the query targets the user's own server. Pass `Some(node)` to scope the
    /// query to a particular node of the entity (e.g. an ad-hoc command);
    /// otherwise pass `None`.
    ///
    /// Returns [`XmppError::Protocol`] if the entity answers with an IQ error
    /// (e.g. it does not support service discovery), [`XmppError::Timeout`] if
    /// no reply arrives within `timeout`, or [`XmppError::Disconnected`] if the
    /// connection drops while waiting.
    pub async fn disco_info(&mut self, to: Option<&str>, node: Option<&str>, timeout: Duration) -> Result<DiscoInfo, XmppError>
    {
        let id = self.next_iq_id("disco");
        let request = stanza::disco::DiscoInfoRequest::new(
            id.clone(),
            to.map(|s| s.to_string()),
            node.map(|s| s.to_string()),
        );

        let reply = self.request_iq(&id, &request, to, timeout).await?;
        let result = stanza::disco::DiscoInfoResult::from_xml(&reply).map_err(XmppError::Parse)?;

        // An error reply commonly echoes an empty `<query/>`, so detect failure
        // from the iq type rather than the presence of the query payload.
        if result.iq_type == "error"
        {
            return Err(iq_error("disco#info", &result.iq_type));
        }
        let query = result.query.ok_or_else(|| iq_error("disco#info", &result.iq_type))?;

        let identities = query.identities.into_iter().map(|i| DiscoIdentity
        {
            category: i.category,
            kind: i.kind,
            name: i.name,
        }).collect();
        let features = query.features.into_iter().map(|f| f.var).collect();

        return Ok(DiscoInfo { identities, features });
    }

    /// Send an [XEP-0030](https://xmpp.org/extensions/xep-0030.html) service
    /// discovery **items** query and wait for the reply.
    ///
    /// The reply lists the [`DiscoItem`]s hosted by the target entity, such as
    /// the rooms on a conference service. When `to` is `None` the query targets
    /// the user's own server. Pass `Some(node)` to scope the query to a
    /// particular node; otherwise pass `None`.
    ///
    /// Returns [`XmppError::Protocol`] if the entity answers with an IQ error,
    /// [`XmppError::Timeout`] if no reply arrives within `timeout`, or
    /// [`XmppError::Disconnected`] if the connection drops while waiting.
    pub async fn disco_items(&mut self, to: Option<&str>, node: Option<&str>, timeout: Duration) -> Result<Vec<DiscoItem>, XmppError>
    {
        let id = self.next_iq_id("disco");
        let request = stanza::disco::DiscoItemsRequest::new(
            id.clone(),
            to.map(|s| s.to_string()),
            node.map(|s| s.to_string()),
        );

        let reply = self.request_iq(&id, &request, to, timeout).await?;
        let result = stanza::disco::DiscoItemsResult::from_xml(&reply).map_err(XmppError::Parse)?;

        // An error reply commonly echoes an empty `<query/>`, so detect failure
        // from the iq type rather than the presence of the query payload.
        if result.iq_type == "error"
        {
            return Err(iq_error("disco#items", &result.iq_type));
        }
        let query = result.query.ok_or_else(|| iq_error("disco#items", &result.iq_type))?;

        let items = query.items.into_iter().map(|i| DiscoItem
        {
            jid: i.jid,
            name: i.name,
            node: i.node,
        }).collect();

        return Ok(items);
    }

    /// Query a [XEP-0313](https://xmpp.org/extensions/xep-0313.html) message
    /// archive ("Message Archive Management") and receive its results on a
    /// dedicated stream.
    ///
    /// When `to` is `None` the user's own archive on their bare JID is
    /// queried; pass a JID such as a MUC room (`room@conference.example.com`)
    /// to query that archive instead. The [`MamQueryParams`] narrow the
    /// results (by JID, time, or archive UIDs) and control
    /// [RSM](https://xmpp.org/extensions/xep-0059.html) paging.
    ///
    /// The server streams matching messages back as archive results; the
    /// returned [`MamQueryHandle`] yields them one by one via
    /// [`next_message`](MamQueryHandle::next_message) and carries the final
    /// page summary via [`finish`](MamQueryHandle::finish). Results go to the
    /// handle rather than the main event channel, so a large page cannot
    /// block (or be lost among) ordinary events.
    ///
    /// Both results and the closing reply must come from the archive that
    /// was queried — matched against its exact bare JID, so a
    /// resource-qualified sender (or any other JID) is disregarded, as
    /// XEP-0313 §8.2 requires. The one exception is the implicit own archive
    /// (`to = None`), which answers impersonally and may omit the `from`
    /// attribute. Results for unknown queryids are also disregarded.
    ///
    /// A failing query is reported by `finish`: the archive may reply with
    /// `item-not-found` (an unknown UID in an extended filter), `forbidden`
    /// (no access to that archive), or another error. Callers are encouraged
    /// to check [`mam_supported`](Self::mam_supported) first and to advertise
    /// nothing themselves — this client consumes archives, it does not host
    /// one.
    pub async fn mam_query(&mut self, to: Option<&str>, params: MamQueryParams) -> Result<MamQueryHandle, XmppError>
    {
        // One identifier serves as both the IQ id and the queryid, so the
        // reader task can tie the closing reply to this query's channel.
        let id = self.next_iq_id("mam");

        // The bare JID results must originate from: the archive we asked for,
        // or our own account when no `to` was given.
        let archive = match to
        {
            Some(to) => bare_jid(to).to_string(),
            None => bare_jid(&self.bound_jid).to_string(),
        };
        // Only the implicit own archive is answered impersonally; a MUC or
        // other explicitly queried archive sends from its own bare JID.
        let own_archive = to.is_none();

        let (result_tx, result_rx) = mpsc::unbounded_channel();
        let (fin_tx, fin_rx) = oneshot::channel();

        // Register both before writing the query so no result can arrive to a
        // reader that does not expect it. The fin reply must come from the
        // archive itself: an IQ reply from any other source (even with the
        // right id) must not be able to close the query.
        let fin_source = if own_archive
        {
            PendingIqSource::Impersonal
        }
        else
        {
            PendingIqSource::Exact(archive.clone())
        };
        self.pending_iqs.lock().unwrap().insert(id.clone(), PendingIq { source: fin_source, tx: fin_tx });
        self.mam_queries.lock().unwrap().insert(
            id.clone(),
            MamQuerySink { archive, own_archive, tx: result_tx },
        );

        let request = stanza::mam::MamQueryRequest::new(
            id.clone(),
            to.map(|s| s.to_string()),
            id.clone(),
            params,
        );

        if let Err(e) = self.send_stanza(&request.as_bytes()).await
        {
            self.pending_iqs.lock().unwrap().remove(&id);
            self.mam_queries.lock().unwrap().remove(&id);
            return Err(e);
        }

        return Ok(MamQueryHandle
        {
            queryid: id,
            results: result_rx,
            fin: Some(fin_rx),
        });
    }

    /// Ask service discovery which [XEP-0313
    /// Message Archive Management](https://xmpp.org/extensions/xep-0313.html)
    /// features an entity advertises.
    ///
    /// As with [`disco_info`](Self::disco_info), `None` queries the user's own
    /// bare JID; pass a MUC room JID to check that room's archive. Basic
    /// support (`urn:xmpp:mam:2`) covers the `with`/`start`/`end` filters;
    /// [`MamSupport::extended`] additionally covers the `before-id`,
    /// `after-id`, and `ids` filters, flipped pages, and metadata queries.
    /// Returns a communication error if service discovery itself fails.
    pub async fn mam_supported(&mut self, to: Option<&str>, timeout: Duration) -> Result<MamSupport, XmppError>
    {
        let target = match to
        {
            Some(to) => to.to_string(),
            None => bare_jid(&self.bound_jid).to_string(),
        };
        let info = self.disco_info(Some(&target), None, timeout).await?;

        return Ok(MamSupport
        {
            basic: info.has_feature(stanza::mam::MAM_NS),
            extended: info.has_feature(stanza::mam::MAM_EXTENDED_NS),
        });
    }

    /// Ask an archive which query form fields it supports (XEP-0313 §4.1.5).
    ///
    /// The always-mandatory fields are `with`, `start`, and `end`; the reply
    /// may list further fields (e.g. `before-id`, `after-id`, `ids`, or
    /// extension-specific fields in Clark notation) that this client will
    /// pass through uninterpreted — construct such filters via
    /// [`mam_query`](Self::mam_query) with the matching
    /// [`MamQueryParams`] fields. When `to` is `None` the user's own archive
    /// is asked.
    pub async fn mam_supported_fields(&mut self, to: Option<&str>, timeout: Duration) -> Result<Vec<MamFormField>, XmppError>
    {
        let id = self.next_iq_id("mamform");
        let request = stanza::mam::MamFormRequest::new(id.clone(), to.map(|s| s.to_string()));

        let reply = self.request_iq(&id, &request, to, timeout).await?;
        let result = stanza::mam::MamFieldsResult::from_xml(&reply).map_err(XmppError::Parse)?;

        if result.iq_type == "error"
        {
            return Err(iq_error("mam form", "error"));
        }
        let query = result.query.ok_or_else(|| iq_error("mam form", &result.iq_type))?;

        let fields = query.x
            .map(|form| form.fields.into_iter().map(Into::into).collect())
            .unwrap_or_default();

        return Ok(fields);
    }

    /// Ask an archive for its metadata: the archive UIDs and timestamps of
    /// the oldest and newest stored messages (XEP-0313 §5).
    ///
    /// An empty archive yields `None` for both ends. This requires the
    /// archive to advertise `urn:xmpp:mam:2#extended` (see
    /// [`mam_supported`](Self::mam_supported)); when `to` is `None` the
    /// user's own archive is queried.
    ///
    /// Returns [`XmppError::Protocol`] if the archive replies with an IQ
    /// error, [`XmppError::Timeout`] if no reply arrives within `timeout`, or
    /// [`XmppError::Disconnected`] if the connection drops while waiting.
    pub async fn mam_metadata(&mut self, to: Option<&str>, timeout: Duration) -> Result<MamArchiveMetadata, XmppError>
    {
        let id = self.next_iq_id("mammeta");
        let request = stanza::mam::MamMetadataRequest::new(id.clone(), to.map(|s| s.to_string()));

        let reply = self.request_iq(&id, &request, to, timeout).await?;
        let result = stanza::mam::MamMetadataResult::from_xml(&reply).map_err(XmppError::Parse)?;

        if result.iq_type == "error"
        {
            return Err(iq_error("mam metadata", "error"));
        }
        let metadata = result.metadata.ok_or_else(|| iq_error("mam metadata", &result.iq_type))?;

        return Ok(metadata.into());
    }

    /// Whether [XEP-0198](https://xmpp.org/extensions/xep-0198.html) stream
    /// management was negotiated for this session.
    ///
    /// Stream management is requested automatically during connection whenever
    /// the server advertises it. When enabled, this client answers the server's
    /// acknowledgement requests and [`request_ack`](Self::request_ack) can be
    /// used to confirm delivery of sent stanzas.
    pub fn is_stream_management_enabled(&self) -> bool
    {
        return self.sm_state.is_enabled();
    }

    /// Request an [XEP-0198](https://xmpp.org/extensions/xep-0198.html) stream
    /// acknowledgement and wait until the server confirms it has handled every
    /// stanza sent so far.
    ///
    /// This sends `<r/>` and waits for the matching `<a h='N'/>`. Because stream
    /// management counts stanzas in order, a returned `Ok(())` means the server
    /// has received and processed all stanzas written before this call — a
    /// stronger delivery guarantee than a [`ping`](Self::ping), which only
    /// proves the peer is reachable.
    ///
    /// Returns [`XmppError::Protocol`] if stream management was not negotiated
    /// (check [`is_stream_management_enabled`](Self::is_stream_management_enabled)
    /// first), or [`XmppError::Timeout`] if no acknowledgement arrives within
    /// `timeout`.
    pub async fn request_ack(&mut self, timeout: Duration) -> Result<(), XmppError>
    {
        if !self.sm_state.is_enabled()
        {
            return Err(XmppError::Protocol("stream management is not enabled".to_string()));
        }

        // The count the server must reach to have acknowledged everything sent
        // before this `<r/>` (which is itself a control element and uncounted).
        let target = self.sm_state.outbound_count();
        let deadline = tokio::time::Instant::now() + timeout;

        self.writer.lock().await.write(&stanza::sm::AckRequest.as_bytes()).await?;

        loop
        {
            // Register interest before reading the counter so an ack that lands
            // between the check and the await is not missed.
            let notified = self.sm_state.acked.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if ack_reached(self.sm_state.last_ack(), target)
            {
                return Ok(());
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero()
            {
                return Err(XmppError::Timeout("no stream-management acknowledgement".to_string()));
            }

            if tokio::time::timeout(remaining, notified).await.is_err()
            {
                return Err(XmppError::Timeout("no stream-management acknowledgement".to_string()));
            }
        }
    }

    /// Replace the identities and features this client advertises when it
    /// answers an incoming [XEP-0030](https://xmpp.org/extensions/xep-0030.html)
    /// service discovery **info** query.
    ///
    /// By default a client advertises a single `client`/`bot` identity named
    /// `libxmpp` and the two service-discovery features it answers. Call this to
    /// present a different identity or to advertise additional features the
    /// surrounding application supports (using [`add_disco_feature`] for the
    /// latter is usually more convenient). Takes effect for queries received
    /// after it returns.
    ///
    /// [`add_disco_feature`]: Self::add_disco_feature
    pub fn set_disco_info(&self, info: DiscoInfo)
    {
        self.local_disco.lock().unwrap().info = info;
    }

    /// Advertise an additional feature namespace (e.g.
    /// `http://jabber.org/protocol/muc`) in replies to service discovery info
    /// queries. A namespace already advertised is not added again.
    pub fn add_disco_feature(&self, var: &str)
    {
        let mut disco = self.local_disco.lock().unwrap();
        if !disco.info.features.iter().any(|f| f == var)
        {
            disco.info.features.push(var.to_string());
        }
    }

    /// Replace the items this client advertises when it answers an incoming
    /// service discovery **items** query.
    ///
    /// A plain client hosts nothing and so advertises an empty list by default.
    pub fn set_disco_items(&self, items: Vec<DiscoItem>)
    {
        self.local_disco.lock().unwrap().items = items;
    }

    /// Set the URI advertised as the `node` of this client's
    /// [XEP-0115](https://xmpp.org/extensions/xep-0115.html) entity-capabilities
    /// `<c/>` element.
    ///
    /// The node identifies the client software and defaults to the libxmpp
    /// project homepage. It takes effect the next time capabilities are
    /// broadcast, so call [`send_presence`](Self::send_presence) afterwards to
    /// re-advertise.
    pub fn set_caps_node(&self, node: &str)
    {
        self.local_disco.lock().unwrap().caps_node = node.to_string();
    }

    /// The current [XEP-0115](https://xmpp.org/extensions/xep-0115.html)
    /// verification hash (`ver`) for the capabilities this client advertises,
    /// derived from its disco info.
    ///
    /// This is the value paired with the caps node in the `<c/>` element; it
    /// changes whenever the advertised identities or features change.
    pub fn caps_ver(&self) -> String
    {
        return stanza::caps::compute_ver(&self.local_disco.lock().unwrap().info);
    }

    /// Broadcast available presence advertising this client's current
    /// [XEP-0115](https://xmpp.org/extensions/xep-0115.html) entity
    /// capabilities.
    ///
    /// An initial presence is sent automatically on connect; call this to
    /// re-advertise after changing the disco info or caps node (e.g. via
    /// [`add_disco_feature`](Self::add_disco_feature) or
    /// [`set_caps_node`](Self::set_caps_node)) so peers refresh their cached
    /// view of this client's capabilities.
    pub async fn send_presence(&self) -> Result<(), XmppError>
    {
        let presence = build_caps_presence(&self.local_disco);
        return self.send_stanza(&presence.as_bytes()).await;
    }

    /// Allocate the next unique IQ stanza `id`, tagged with `prefix` so it is
    /// recognisable in logs (e.g. `ping_3`, `disco_7`).
    fn next_iq_id(&mut self, prefix: &str) -> String
    {
        self.next_iq_id += 1;
        return format!("{}_{}", prefix, self.next_iq_id);
    }

    /// Write an outgoing stanza, counting it toward XEP-0198 stream management
    /// when enabled. All the send methods funnel through here so the outbound
    /// stanza counter stays consistent with what the server sees.
    async fn send_stanza(&self, bytes: &[u8]) -> Result<(), XmppError>
    {
        return xmpp::write_stanza(&self.writer, &self.sm_state, bytes).await;
    }

    /// Send an IQ `request` already carrying stanza `id`, then wait for the
    /// matching reply and return its raw XML.
    ///
    /// `expected_from` is the entity the request was addressed to, or `None`
    /// for our own account/server, whose replies are impersonal. The
    /// pending-reply entry records this so the reader can reject a reply from
    /// any other source — stanza ids are predictable, so an id alone proves
    /// nothing about who sent the reply.
    ///
    /// The pending-reply entry is registered before the request is written so
    /// the reader task can never deliver the reply before this call is ready
    /// for it, and is removed again if the write fails or the wait times out.
    async fn request_iq(&mut self, id: &str, request: &dyn Stanza, expected_from: Option<&str>, timeout: Duration) -> Result<String, XmppError>
    {
        // Resolve the reply-source rule up front: our own bare JID answers
        // impersonally even when the request named it, so treat that like a
        // no-`to` request. Discovering e.g. `disco#info` from our own account
        // must not be treated as an unverifiable source.
        let source = match expected_from
        {
            Some(to) if bare_jid(to) != bare_jid(&self.bound_jid) =>
            {
                PendingIqSource::Bare(bare_jid(to).to_string())
            }
            _ => PendingIqSource::Impersonal,
        };
        let (tx, rx) = oneshot::channel();
        self.pending_iqs.lock().unwrap().insert(id.to_string(), PendingIq { source, tx });

        if let Err(e) = self.send_stanza(&request.as_bytes()).await
        {
            self.pending_iqs.lock().unwrap().remove(id);
            return Err(e);
        }

        match tokio::time::timeout(timeout, rx).await
        {
            // Reply arrived (result or error); hand back its XML.
            Ok(Ok(reply)) => return Ok(reply),
            // Sender dropped: the reader task ended, so the connection is gone.
            Ok(Err(_)) => return Err(XmppError::Disconnected),
            // No reply within the deadline; drop the pending entry.
            Err(_) =>
            {
                self.pending_iqs.lock().unwrap().remove(id);
                return Err(XmppError::Timeout(format!("no reply for iq id {}", id)));
            }
        }
    }

    /// Shut down the client.
    ///
    /// Stops the background reader task, waits for it to exit, and
    /// closes the underlying socket. After this call the event
    /// receiver returned from [`XmppClient::new`] will yield `None`.
    pub async fn close(self)
    {
        self.shutdown.notify_one();
        let _ = self.task.await;
        self.writer.lock().await.shutdown().await;
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn mam_fin_conversion_maps_all_fields()
    {
        let parsed = stanza::mam::MamFin
        {
            complete: true,
            stable: Some(false),
            set: Some(stanza::mam::RsmResultSet
            {
                first: Some(stanza::mam::RsmFirst
                {
                    index: Some(7),
                    id: Some("first-uid".to_string()),
                }),
                last: Some("last-uid".to_string()),
                count: Some(42),
            }),
        };

        let fin: MamFin = parsed.into();
        assert!(fin.complete);
        assert_eq!(fin.stable, Some(false));
        assert_eq!(fin.first_id.as_deref(), Some("first-uid"));
        assert_eq!(fin.first_index, Some(7));
        assert_eq!(fin.last_id.as_deref(), Some("last-uid"));
        assert_eq!(fin.count, Some(42));
    }

    #[test]
    fn bare_jid_strips_resource()
    {
        assert_eq!(bare_jid("user@example.com/res"), "user@example.com");
        assert_eq!(bare_jid("user@example.com"), "user@example.com");
    }

    #[test]
    fn sm_state_counts_in_both_directions()
    {
        let sm = SmState::new();
        assert!(!sm.is_enabled());

        sm.enable();
        assert!(sm.is_enabled());

        sm.record_inbound();
        sm.record_inbound();
        assert_eq!(sm.inbound_count(), 2);

        sm.record_outbound();
        assert_eq!(sm.outbound_count(), 1);

        sm.record_ack(5);
        assert_eq!(sm.last_ack(), 5);
    }

    #[test]
    fn ack_reached_handles_normal_progress()
    {
        // The server has reached exactly the target: everything is acknowledged.
        assert!(ack_reached(5, 5));
        // Ahead of the target (a later ack) also counts.
        assert!(ack_reached(6, 5));
        // Behind the target: not yet acknowledged.
        assert!(!ack_reached(4, 5));
    }

    #[test]
    fn ack_reached_handles_counter_wraparound()
    {
        // The 32-bit counter wrapped past 2^32: target just below the wrap, ack
        // just after it, so the ack is still "ahead" in modular terms.
        let target = u32::MAX - 1;
        let acked = 2u32; // wrapped around
        assert!(ack_reached(acked, target));

        // Not yet reached across the wrap boundary.
        assert!(!ack_reached(u32::MAX, 2));
    }

    #[tokio::test]
    async fn finish_is_retryable_after_timeout()
    {
        let (_result_tx, result_rx) = mpsc::unbounded_channel();
        let (fin_tx, fin_rx) = oneshot::channel();
        let mut handle = MamQueryHandle
        {
            queryid: "mam_t".to_string(),
            results: result_rx,
            fin: Some(fin_rx),
        };

        // No reply in time: the query is not abandoned, the caller may simply
        // call again.
        assert!(matches!(
            handle.finish(Duration::from_millis(20)).await,
            Err(XmppError::Timeout(_))
        ));

        // The archive is slow but eventually supplies the closing reply.
        fin_tx.send("<iq type='result' id='mam_t'>\
            <fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>".to_string())
            .unwrap();
        let page = handle.finish(Duration::from_secs(1)).await.unwrap();
        assert!(page.complete);

        // Having succeeded once, the query reports itself as finished.
        assert!(matches!(
            handle.finish(Duration::from_secs(1)).await,
            Err(XmppError::Protocol(_))
        ));
    }

    #[test]
    fn release_pending_disconnects_waiters_and_closes_streams()
    {
        let pending_iqs: PendingIqs = Arc::new(Mutex::new(HashMap::new()));
        let mam_queries: PendingMamQueries = Arc::new(Mutex::new(HashMap::new()));

        let (iq_tx, mut iq_rx) = oneshot::channel();
        pending_iqs.lock().unwrap().insert(
            "iq_1".to_string(),
            PendingIq { source: PendingIqSource::Impersonal, tx: iq_tx },
        );
        let (result_tx, mut result_rx) = mpsc::unbounded_channel();
        mam_queries.lock().unwrap().insert(
            "mam_1".to_string(),
            MamQuerySink { archive: "coven@chat.shakespeare.lit".to_string(), own_archive: false, tx: result_tx },
        );

        // The reader task ending calls this: both registries are dropped, so
        // buffered results drain (try_recv → Disconnected after Empty) and
        // IQ waiters observe the connection loss instead of hanging.
        xmpp::release_pending(&pending_iqs, &mam_queries);

        assert!(matches!(
            iq_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(
            result_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(pending_iqs.lock().unwrap().is_empty());
        assert!(mam_queries.lock().unwrap().is_empty());
    }

    #[test]
    fn archived_message_selects_body_by_language_rules()
    {
        // A default body with tag-alternatives: the sender's default (no
        // xml:lang) is selected.
        let xml = "<message><result xmlns='urn:xmpp:mam:2' queryid='q1' id='1'>\
            <forwarded xmlns='urn:xmpp:forward:0'>\
            <message xmlns='jabber:client'>\
            <body xml:lang='de'>Hallo</body>\
            <body>Hello</body>\
            <body xml:lang='en'>Hello there</body>\
            </message></forwarded></result></message>";
        let archived: MamArchivedMessage = stanza::mam::MamResultMessage::from_xml(xml).unwrap().into();
        assert_eq!(archived.body.as_deref(), Some("Hello"));

        // Only tagged languages: the first alternative is selected.
        let xml = "<message><result xmlns='urn:xmpp:mam:2' queryid='q1' id='2'>\
            <forwarded xmlns='urn:xmpp:forward:0'>\
            <message xmlns='jabber:client'>\
            <body xml:lang='de'>Hallo</body>\
            <body xml:lang='en'>Hello</body>\
            </message></forwarded></result></message>";
        let archived: MamArchivedMessage = stanza::mam::MamResultMessage::from_xml(xml).unwrap().into();
        assert_eq!(archived.body.as_deref(), Some("Hallo"));
    }
}
