use tokio::sync::mpsc;
use std::collections::{ HashMap, HashSet };

use crate::PendingIqs;

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::Event;

use crate::{ XmppEvent, RoomMember, LocalDiscoState, SharedWriter, SharedSmState, PendingMamQueries };
use crate::error::XmppError;
use crate::tcp_stream::Tcp;
use crate::stanza;
use crate::stanza::Stanza;
use crate::xml_framer::XmlFramer;
use crate::MamArchivedMessage;

/// Establish and negotiate an XMPP session: TCP, STARTTLS, SASL, resource
/// binding and — when the server offers it — XEP-0198 stream management.
///
/// The returned `bool` reports whether stream management was successfully
/// enabled, so the caller can start counting stanzas in both directions.
pub async fn setup_connection(event_tx: &mpsc::Sender<XmppEvent>, jid: &str, password: &str) -> Result<(String, Tcp, bool), XmppError>
{
    let (username, domain) = parse_jid(jid)?;

    let _ = event_tx.send(XmppEvent::Connecting).await;
    let mut tcp = Tcp::new()
        .connect(domain.to_string(), 5222).await?;

    let mut framer = XmlFramer::new();

    log::debug!("Opening initial stream...");

    tcp.send(&stanza::stream::Stream::new(jid.to_string(), domain.to_string()).as_bytes()).await?;
    let (_stream, mut features) = read_stream_and_features(&mut tcp, &mut framer).await?;

    // TLS
    if features.starttls.is_some()
    {
        let _ = event_tx.send(XmppEvent::EstablishingTls).await;
        log::debug!("Starting TLS negotiation...");

        tcp.send(&stanza::stream::StartTlsRequest.as_bytes()).await?;
        let response = read_frame(&mut tcp, &mut framer).await?;

        if response.contains("<failure")
        {
            return Err(XmppError::Tls("server refused STARTTLS".to_string()));
        }

        tcp = tcp.add_tls().await?;
        framer.reset();

        log::debug!("TLS established");
        log::debug!("Reopening stream over TLS...");

        tcp.send(&stanza::stream::Stream::new(jid.to_string(), domain.to_string()).as_bytes()).await?;
        let (_stream, new_features) = read_stream_and_features(&mut tcp, &mut framer).await?;
        features = new_features;
    }

    // Never send credentials over an unencrypted channel.
    if !tcp.is_encrypted()
    {
        return Err(XmppError::TlsRequired);
    }

    // SASL authentication
    if let Some(ref mechs) = features.mechanisms
    {
        let mechanism = select_mechanism(&mechs.mechanism)?;

        let _ = event_tx.send(XmppEvent::Authenticating).await;
        log::debug!("Starting SASL {:?} authentication...", mechanism);

        do_sasl(&mut tcp, &mut framer, username, password, &mechanism).await?;
        framer.reset();

        log::debug!("SASL authentication successful");

        log::debug!("Reopening stream after authentication...");
        tcp.send(&stanza::stream::Stream::new(jid.to_string(), domain.to_string()).as_bytes()).await?;
        let (_stream, new_features) = read_stream_and_features(&mut tcp, &mut framer).await?;
        features = new_features;
    }
    else
    {
        // Require authentication.
        return Err(XmppError::Protocol("server does not offer SASL mechanisms".to_string()));
    }

    // Resource binding
    let bound_jid = if features.bind.is_some()
    {
        log::debug!("Binding resource...");
        do_bind(&mut tcp, &mut framer).await?
    }
    else
    {
        jid.to_string()
    };

    log::info!("Bound JID: {}", bound_jid);

    // XEP-0198 stream management. Enabled once the resource is bound, so the
    // server counts our stanzas (and we count its) from this point on. Requested
    // only when advertised; a refusal is non-fatal and simply leaves it off.
    let sm_enabled = if !features.sm.is_empty()
    {
        enable_stream_management(&mut tcp, &mut framer).await?
    }
    else
    {
        false
    };

    return Ok((bound_jid, tcp, sm_enabled));
}

/// Ask the server to enable XEP-0198 stream management and report whether it
/// agreed.
///
/// Sends `<enable/>` and inspects the reply: `<enabled/>` turns management on,
/// while a `<failed/>` (or anything else) leaves it off. A refusal is not an
/// error — the session is fully usable without stream management.
async fn enable_stream_management(tcp: &mut Tcp, framer: &mut XmlFramer) -> Result<bool, XmppError>
{
    log::debug!("Requesting stream management (XEP-0198)...");

    tcp.send(&stanza::sm::Enable.as_bytes()).await?;
    let frame = read_frame(tcp, framer).await?;

    // Distinguish `<enabled/>` from `<failed/>` by the element name rather than
    // by deserializing, since a `<failed/>` would parse into the same optional
    // fields and be mistaken for success.
    match peek_root(&frame)
    {
        Some((root, _, _, _)) if root == "enabled" =>
        {
            match stanza::sm::Enabled::from_xml(&frame)
            {
                Ok(enabled) => log::debug!("Stream management enabled: {:?}", enabled),
                Err(_) => log::debug!("Stream management enabled"),
            }
            return Ok(true);
        }
        _ =>
        {
            log::warn!("Server declined stream management: {}", frame);
            return Ok(false);
        }
    }
}

pub fn parse_jid(jid: &str) -> Result<(&str, &str), XmppError>
{
    let at = jid.find('@').ok_or_else(|| XmppError::InvalidJid(format!("missing '@': {}", jid)))?;
    let username = &jid[..at];
    let domain = &jid[at + 1..];

    // Strip any resource part (after '/') so a full JID like
    // `user@example.com/resource` still resolves to the bare domain.
    let domain = match domain.find('/')
    {
        Some(slash) => &domain[..slash],
        None => domain,
    };

    return Ok((username, domain));
}

async fn read_frame(tcp: &mut Tcp, framer: &mut XmlFramer) -> Result<String, XmppError>
{
    loop
    {
        if let Some(frame) = framer.try_next()
        {
            return Ok(frame);
        }

        let data = tcp.recv().await?;
        framer.feed(&data);
    }
}

async fn read_stream_and_features(
    tcp: &mut Tcp,
    framer: &mut XmlFramer,
) -> Result<(stanza::stream::Stream, stanza::stream::StreamFeatures), XmppError>
{
    let header = read_frame(tcp, framer).await?;
    let (stream, _) = stanza::stream::Stream::from_xml(&header).map_err(XmppError::Parse)?;

    log::debug!("Stream opened: {:?}", stream);

    let features_xml = read_frame(tcp, framer).await?;
    let features = stanza::stream::StreamFeatures::from_xml(&features_xml).map_err(XmppError::Parse)?;

    log::debug!("Stream features: {:?}", features);

    return Ok((stream, features));
}

#[derive(Debug)]
enum SaslMechanism
{
    ScramSha512,
    ScramSha256,
    ScramSha1,
    Plain,
}

fn select_mechanism(mechanisms: &[String]) -> Result<SaslMechanism, XmppError>
{
    if mechanisms.iter().any(|m| m == "SCRAM-SHA-512") { return Ok(SaslMechanism::ScramSha512); }
    if mechanisms.iter().any(|m| m == "SCRAM-SHA-256") { return Ok(SaslMechanism::ScramSha256); }
    if mechanisms.iter().any(|m| m == "SCRAM-SHA-1") { return Ok(SaslMechanism::ScramSha1); }
    if mechanisms.iter().any(|m| m == "PLAIN") { return Ok(SaslMechanism::Plain); }

    return Err(XmppError::NoSaslMechanism);
}

async fn do_sasl(
    tcp: &mut Tcp,
    framer: &mut XmlFramer,
    username: &str,
    password: &str,
    mechanism: &SaslMechanism,
) -> Result<(), XmppError>
{
    match mechanism
    {
        SaslMechanism::ScramSha512 =>
        {
            let mut scram = stanza::sasl::ScramSha512Client::new(username, password, "SCRAM-SHA-512");
            do_sasl_scram(tcp, framer, &mut scram).await
        }
        SaslMechanism::ScramSha256 =>
        {
            let mut scram = stanza::sasl::ScramSha256Client::new(username, password, "SCRAM-SHA-256");
            do_sasl_scram(tcp, framer, &mut scram).await
        }
        SaslMechanism::ScramSha1 =>
        {
            let mut scram = stanza::sasl::ScramSha1Client::new(username, password, "SCRAM-SHA-1");
            do_sasl_scram(tcp, framer, &mut scram).await
        }
        SaslMechanism::Plain =>
        {
            let auth = stanza::sasl::PlainAuth::new(username, password);
            do_sasl_plain(tcp, framer, &auth).await
        }
    }
}

async fn do_sasl_scram(
    tcp: &mut Tcp,
    framer: &mut XmlFramer,
    scram: &mut dyn stanza::sasl::ScramAuth,
) -> Result<(), XmppError>
{
    // Send <auth>
    tcp.send(scram.auth_xml().as_bytes()).await?;

    // Read <challenge>
    let challenge_xml = read_frame(tcp, framer).await?;
    if stanza::sasl::is_failure(&challenge_xml)
    {
        return Err(XmppError::Auth(challenge_xml));
    }

    let challenge_b64 = stanza::sasl::parse_challenge(&challenge_xml).map_err(XmppError::Parse)?;

    // Send <response>
    let response_xml = scram.response_xml(&challenge_b64).map_err(XmppError::Auth)?;
    tcp.send(response_xml.as_bytes()).await?;

    // Read <success>
    let success_xml = read_frame(tcp, framer).await?;
    if stanza::sasl::is_failure(&success_xml)
    {
        return Err(XmppError::Auth(success_xml));
    }

    let success_b64 = stanza::sasl::parse_success(&success_xml).map_err(XmppError::Parse)?;
    scram.verify_success(&success_b64).map_err(XmppError::Auth)?;

    return Ok(());
}

async fn do_sasl_plain(
    tcp: &mut Tcp,
    framer: &mut XmlFramer,
    auth: &stanza::sasl::PlainAuth,
) -> Result<(), XmppError>
{
    tcp.send(auth.auth_xml().as_bytes()).await?;

    let response_xml = read_frame(tcp, framer).await?;
    if stanza::sasl::is_failure(&response_xml)
    {
        return Err(XmppError::Auth(response_xml));
    }

    return Ok(());
}

async fn do_bind(
    tcp: &mut Tcp,
    framer: &mut XmlFramer,
) -> Result<String, XmppError>
{
    let bind_req = stanza::bind::BindRequest::new("bind_1".to_string(), None);
    tcp.send(&bind_req.as_bytes()).await?;

    let result_xml = read_frame(tcp, framer).await?;
    let result = stanza::bind::BindResult::from_xml(&result_xml).map_err(XmppError::Parse)?;

    if result.iq_type != "result"
    {
        return Err(XmppError::Bind(format!("server returned {:?}", result)));
    }

    return result.bind
        .and_then(|b| b.jid)
        .ok_or_else(|| XmppError::Bind("no JID in bind result".to_string()));
}

/// Inspect only the root element of a stanza, returning its local name and the
/// values of its `type`, `id`, and `from` attributes. Dispatch is driven by
/// this parsed view rather than substring matching, so body text can never be
/// mistaken for markup.
fn peek_root(xml: &str) -> Option<(String, Option<String>, Option<String>, Option<String>)>
{
    let mut reader = Reader::from_str(xml);

    loop
    {
        match reader.read_event()
        {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) =>
            {
                let local = e.local_name();
                let name = local.as_ref().to_string();

                let mut stanza_type = None;
                let mut id = None;
                let mut from = None;
                for attr in e.attributes().flatten()
                {
                    match attr.key.local_name().as_ref()
                    {
                        "type" => stanza_type = attr.normalized_value(XmlVersion::Explicit1_0).ok().map(|v| v.to_string()),
                        "id" => id = attr.normalized_value(XmlVersion::Explicit1_0).ok().map(|v| v.to_string()),
                        "from" => from = attr.normalized_value(XmlVersion::Explicit1_0).ok().map(|v| v.to_string()),
                        _ => {}
                    }
                }

                return Some((name, stanza_type, id, from));
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Write an outgoing **stanza** through the shared writer, counting it toward
/// XEP-0198 stream management when enabled.
///
/// The count is bumped while the writer lock is held, so the outbound counter
/// advances in the exact order stanzas hit the wire even when the owning client
/// and the reader task (auto-replying to IQs) write concurrently. Only real
/// stanzas (`message`/`presence`/`iq`) go through here; stream-management
/// control elements (`<r/>`, `<a/>`) are written directly and never counted.
pub(crate) async fn write_stanza(writer: &SharedWriter, sm: &SharedSmState, bytes: &[u8]) -> Result<(), XmppError>
{
    let mut w = writer.lock().await;
    w.write(bytes).await?;
    if sm.is_enabled()
    {
        sm.record_outbound();
    }

    return Ok(());
}

pub async fn process_stanza(
    xml: &str,
    event_tx: &mpsc::Sender<XmppEvent>,
    pending_joins: &mut HashMap<String, Vec<RoomMember>>,
    pending_messages: &mut HashMap<String, Vec<XmppEvent>>,
    joined_rooms: &mut HashSet<String>,
    pending_iqs: &PendingIqs,
    writer: &SharedWriter,
    local_disco: &LocalDiscoState,
    sm: &SharedSmState,
    mam_queries: &PendingMamQueries,
    own_bare: &str,
)
{
    let (root, stanza_type, id, from) = match peek_root(xml)
    {
        Some(v) => v,
        None => return,
    };

    // XEP-0198 control elements are not stanzas: handle them without counting or
    // routing, then stop. `<r/>` must be answered with our handled-stanza count;
    // `<a/>` reports how many of our stanzas the server has handled.
    match root.as_str()
    {
        "r" =>
        {
            let ack = stanza::sm::Ack::new(sm.inbound_count());
            if let Err(e) = writer.lock().await.write(&ack.as_bytes()).await
            {
                log::warn!("Failed to answer stream-management <r/>: {}", e);
            }
            return;
        }
        "a" =>
        {
            match stanza::sm::Ack::from_xml(xml)
            {
                Ok(ack) => sm.record_ack(ack.h()),
                Err(e) => log::warn!("Failed to parse stream-management <a/>: {}", e),
            }
            return;
        }
        _ => {}
    }

    // Count every stanza we handle so the server's next `<r/>` can be answered.
    if sm.is_enabled() && matches!(root.as_str(), "message" | "presence" | "iq")
    {
        sm.record_inbound();
    }

    match (root.as_str(), stanza_type.as_deref())
    {
        ("presence", Some("error")) =>
        {
            process_presence_error(xml, event_tx, pending_joins, pending_messages).await;
        }
        ("presence", _) =>
        {
            // Surface any XEP-0115 caps first; the same presence is then handled
            // for MUC roster/room semantics.
            process_entity_caps(xml, event_tx).await;
            process_muc_presence(xml, event_tx, pending_joins, pending_messages, joined_rooms).await;
        }
        ("message", stanza_type) =>
        {
            // XEP-0313 archive results arrive inside message stanzas (normally
            // untyped). The namespace pre-check keeps ordinary messages off the
            // parse path; when the stanza is a MAM result, normal dispatch
            // must not run.
            let handled_as_mam = xml.contains(stanza::mam::MAM_NS)
                && process_mam_result(xml, mam_queries).await;

            if !handled_as_mam
            {
                match stanza_type
                {
                    Some("chat") =>
                    {
                        process_chat_message(xml, event_tx).await;
                    }
                    Some("groupchat") =>
                    {
                        process_groupchat_message(xml, event_tx, pending_joins, pending_messages, joined_rooms).await;
                    }
                    _ => {}
                }
            }
        }
        ("iq", Some("result")) | ("iq", Some("error")) =>
        {
            // Wake any caller awaiting this IQ's reply, handing over the raw
            // reply stanza so it can parse the response body. Both a result and
            // an error count as a reply: either proves the peer is reachable.
            //
            // But a reply is only accepted from the entity that was asked:
            // stanza ids are predictable, so a reply correlated by id alone
            // would let any entity forge completion of a pending request —
            // including a MAM query's `<fin/>`, truncating or fabricating its
            // result stream. A rejected reply is merely discarded: the entry
            // stays registered so the genuine reply can still arrive.
            if let Some(id) = id
            {
                // Everything this reply may complete validates its source:
                // the pending request (if one is registered) is checked
                // against the entity that was asked, and the MAM query (if
                // one is open) against the queried archive. Both checks
                // agree in normal operation, but the query's result stream
                // must also close when only it is registered.
                let entry_source = pending_iqs.lock().unwrap().get(&id)
                    .map(|entry| entry.source.clone());
                let open_query = mam_queries.lock().unwrap().get(&id)
                    .map(|sink| (sink.archive.clone(), sink.own_archive));
                let query_source_ok = open_query.as_ref()
                    .map(|(archive, own_archive)| mam_source_matches(archive, *own_archive, from.as_deref()))
                    .unwrap_or(true);

                let accepted = entry_source.as_ref()
                    .map(|source| source.accepts(from.as_deref(), own_bare))
                    .unwrap_or(true)
                    && query_source_ok;

                if accepted
                {
                    let entry = pending_iqs.lock().unwrap().remove(&id);
                    if let Some(entry) = entry
                    {
                        let _ = entry.tx.send(xml.to_string());
                    }

                    // An IQ reply with a MAM query's id terminates that query (the
                    // <fin/> result, or an error such as item-not-found). Closing
                    // its result stream makes the caller's next_message() yield
                    // None; results buffered before the fin remain available.
                    mam_queries.lock().unwrap().remove(&id);
                }
                else if entry_source.is_some() || open_query.is_some()
                {
                    log::warn!(
                        "Disregarding IQ reply with id {} from {} (expected a different source)",
                        id,
                        from.as_deref().unwrap_or("(no from)")
                    );
                    // A rejected reply registers nothing: the genuine reply
                    // can still arrive and complete the request or query.
                }
            }
        }
        ("iq", Some("get")) =>
        {
            // Another entity is querying us; answer the ones we understand
            // (XEP-0030 service discovery). Unhandled gets are ignored.
            process_iq_get(xml, writer, local_disco, sm).await;
        }
        _ => {}
    }
}

/// Answer an incoming `<iq type='get'>`. XEP-0199 pings and XEP-0030 service
/// discovery queries are handled; anything else is ignored.
async fn process_iq_get(
    xml: &str,
    writer: &SharedWriter,
    local_disco: &LocalDiscoState,
    sm: &SharedSmState,
)
{
    let response_xml = match build_iq_get_reply(xml, local_disco)
    {
        Some(reply) => reply,
        None => return,
    };

    // The reply is an `<iq type='result'>`, a counted stanza under stream
    // management, so route it through `write_stanza`.
    if let Err(e) = write_stanza(writer, sm, response_xml.as_bytes()).await
    {
        log::warn!("Failed to reply to incoming iq get: {}", e);
    }
}

/// Build the reply to an incoming `<iq type='get'>`, or `None` if it is a kind
/// we do not answer (or lacks the `from`/`id` needed to reply).
///
/// Kept synchronous and separate from the socket write so the disco state lock
/// is never held across an await, and so the routing is unit-testable without a
/// connection.
fn build_iq_get_reply(xml: &str, local_disco: &LocalDiscoState) -> Option<String>
{
    // XEP-0199 ping: acknowledge with an empty result.
    if let Ok(ping) = stanza::ping::IncomingPing::from_xml(xml)
    {
        if ping.ping.xmlns == stanza::ping::PING_NS
        {
            let to = ping.from?;
            let id = ping.id?;
            return Some(stanza::ping::PongResponse::new(id, to).to_xml());
        }
    }

    // XEP-0030 service discovery: advertise our identities, features, or items.
    if let Ok(query) = stanza::disco::IncomingDiscoQuery::from_xml(xml)
    {
        let to = query.from?;
        let id = query.id?;
        let node = query.query.node;

        return match query.query.xmlns.as_str()
        {
            stanza::disco::DISCO_INFO_NS =>
            {
                let info = local_disco.lock().unwrap().info.clone();
                Some(stanza::disco::DiscoInfoResponse::new(id, to, node, info).to_xml())
            }
            stanza::disco::DISCO_ITEMS_NS =>
            {
                let items = local_disco.lock().unwrap().items.clone();
                Some(stanza::disco::DiscoItemsResponse::new(id, to, node, items).to_xml())
            }
            // A query in some other namespace is not service discovery.
            _ => None,
        };
    }

    return None;
}

/// Emit an [`XmppEvent::EntityCapabilities`] when an incoming presence carries
/// an XEP-0115 `<c/>` element.
///
/// A presence with no caps element (or no `from` to attribute them to) produces
/// no event, and this never consumes the presence: MUC handling of the same
/// stanza runs independently afterwards.
async fn process_entity_caps(xml: &str, event_tx: &mpsc::Sender<XmppEvent>)
{
    let presence = match stanza::caps::PresenceCaps::from_xml(xml)
    {
        Ok(p) => p,
        Err(e) =>
        {
            log::warn!("Failed to parse presence for entity caps: {}", e);
            return;
        }
    };

    // Clone the caps fields out before moving `from`, ending the borrow.
    let (node, ver, hash) = match presence.caps()
    {
        Some(caps) => (caps.node.clone(), caps.ver.clone(), caps.hash.clone()),
        None => return,
    };

    let from = match presence.from
    {
        Some(from) => from,
        None => return,
    };

    let _ = event_tx.send(XmppEvent::EntityCapabilities { from, node, ver, hash }).await;
}

/// The §8.2 source check shared by MAM results and their closing `<fin/>`
/// replies: the sender must be exactly the queried bare archive JID. Only the
/// implicit own archive (`own_archive`) answers impersonally, and may omit
/// `from`.
fn mam_source_matches(archive: &str, own_archive: bool, from: Option<&str>) -> bool
{
    return match from
    {
        Some(f) => f == archive,
        None => own_archive,
    };
}

/// Try to handle a message stanza as an XEP-0313 archive result.
///
/// Returns `true` when the stanza really was a MAM result (regardless of
/// whether it was accepted), telling [`process_stanza`] to skip normal message
/// dispatch. Returns `false` for anything else so ordinary messages are
/// unaffected.
///
/// Results are matched to a query by `queryid` and — per XEP-0313 §8.2 —
/// disregarded with a warning when no query is open for them or when their
/// `from` does not match the archive that was queried.
async fn process_mam_result(xml: &str, mam_queries: &PendingMamQueries) -> bool
{
    let parsed = match stanza::mam::MamResultMessage::from_xml(xml)
    {
        Ok(p) => p,
        // Not shaped like a MAM result; let normal message dispatch run.
        Err(_) => return false,
    };

    // A <result/> in some other namespace is not ours.
    if parsed.result.xmlns != stanza::mam::MAM_NS
    {
        return false;
    }

    let Some(queryid) = parsed.result.queryid.clone() else
    {
        // The server MUST echo the queryid for a query that carried one, and
        // we always carry one; treat this as an unsolicited result.
        log::warn!("Disregarding MAM result {} without queryid", parsed.result.id);
        return true;
    };

    let open = mam_queries.lock().unwrap().get(&queryid)
        .map(|sink| (sink.archive.clone(), sink.own_archive, sink.tx.clone()));
    let Some((archive, own_archive, tx)) = open else
    {
        // §8.2: ignore results that do not match an open query.
        log::warn!("Disregarding unsolicited MAM result for unknown queryid {}", queryid);
        return true;
    };

    // §8.2: a client MUST verify that the source of a result matches the
    // queried entity. The archive is always addressed by its bare JID and
    // answers from exactly that JID, so a resource-qualified sender (e.g. a
    // MUC-occupied stanza reflected as `room@service/nick`) or any other JID
    // fails the check. Results for the implicit own archive are the one
    // exception: they are sent impersonally and may omit `from`.
    if !mam_source_matches(&archive, own_archive, parsed.from.as_deref())
    {
        log::warn!(
            "Disregarding MAM result from {} for query {} (archive {})",
            parsed.from.as_deref().unwrap_or("(no from)"), queryid, archive
        );
        return true;
    }

    if tx.send(MamArchivedMessage::from(parsed)).is_err()
    {
        // The receiver was dropped: the query was abandoned by its caller, so
        // stop tracking it.
        mam_queries.lock().unwrap().remove(&queryid);
    }

    return true;
}

/// Drop all pending IQ reply entries and open MAM query registries.
///
/// Called when the reader task exits: with the connection gone no reply can
/// ever arrive, so the registered senders must be dropped. That closes each
/// MAM query's result channel (after buffered results drain) and surfaces
/// `Disconnected` to IQ waiters instead of leaving their channels pending.
pub(crate) fn release_pending(pending_iqs: &PendingIqs, mam_queries: &PendingMamQueries)
{
    pending_iqs.lock().unwrap().clear();
    mam_queries.lock().unwrap().clear();
}

async fn process_presence_error(
    xml: &str,
    event_tx: &mpsc::Sender<XmppEvent>,
    pending_joins: &mut HashMap<String, Vec<RoomMember>>,
    pending_messages: &mut HashMap<String, Vec<XmppEvent>>,
)
{
    let error = match stanza::muc::PresenceErrorStanza::from_xml(xml)
    {
        Ok(e) => e,
        Err(e) =>
        {
            log::warn!("Failed to parse presence error: {}", e);
            return;
        }
    };

    let room = match error.from.find('/')
    {
        Some(slash) => &error.from[..slash],
        None => &error.from,
    };

    pending_joins.remove(room);
    pending_messages.remove(room);

    let _ = event_tx.send(XmppEvent::PresenceError
    {
        from: error.from,
        error_type: error.error_type,
        condition: error.condition,
        text: error.text,
    }).await;
}

async fn process_muc_presence(
    xml: &str,
    event_tx: &mpsc::Sender<XmppEvent>,
    pending_joins: &mut HashMap<String, Vec<RoomMember>>,
    pending_messages: &mut HashMap<String, Vec<XmppEvent>>,
    joined_rooms: &mut HashSet<String>,
)
{
    let presence = match stanza::muc::MucPresence::from_xml(xml)
    {
        Ok(p) => p,
        Err(e) =>
        {
            log::warn!("Failed to parse MUC presence: {}", e);
            return;
        }
    };

    let (room, nick) = match presence.room_and_nick()
    {
        Some(v) => v,
        None => return,
    };

    let is_leave = presence.presence_type.as_deref() == Some("unavailable");

    if is_leave && joined_rooms.contains(room)
    {
        if presence.is_self_presence()
        {
            joined_rooms.remove(room);
            let _ = event_tx.send(XmppEvent::RoomLeft(room.to_string())).await;
        }
        else
        {
            let _ = event_tx.send(XmppEvent::MemberLeft
            {
                room: room.to_string(),
                nick: nick.to_string(),
            }).await;
        }
        return;
    }

    if let Some(x) = presence.muc_user_x()
    {
        let member = RoomMember
        {
            jid: x.jid().map(|s| s.to_string()),
            nick: nick.to_string(),
            affiliation: x.items().next().and_then(|i| i.affiliation.clone()).unwrap_or_default(),
            role: x.items().next().and_then(|i| i.role.clone()).unwrap_or_default(),
            show: presence.show().map(|s| s.to_string()),
            status: presence.status().map(|s| s.to_string()),
        };

        if joined_rooms.contains(room)
        {
            let _ = event_tx.send(XmppEvent::MemberJoined
            {
                room: room.to_string(),
                member,
            }).await;
        }
        else
        {
            let members = pending_joins.entry(room.to_string()).or_default();
            members.push(member);

            if presence.is_self_presence()
            {
                let members = pending_joins.remove(room).unwrap_or_default();
                joined_rooms.insert(room.to_string());
                let _ = event_tx.send(XmppEvent::RoomJoined
                {
                    room: room.to_string(),
                    members,
                }).await;

                for event in pending_messages.remove(room).unwrap_or_default()
                {
                    let _ = event_tx.send(event).await;
                }
            }
        }
    }
}

async fn process_chat_message(xml: &str, event_tx: &mpsc::Sender<XmppEvent>)
{
    let msg = match stanza::chat::IncomingChatMessage::from_xml(xml)
    {
        Ok(m) => m,
        Err(e) =>
        {
            log::warn!("Failed to parse chat message: {}", e);
            return;
        }
    };

    if let (Some(from), Some(body)) = (msg.from, msg.body)
    {
        let delay = msg.delay.map(Into::into);
        let _ = event_tx.send(XmppEvent::DirectMessage { from, body, delay }).await;
    }
}

async fn process_groupchat_message(
    xml: &str,
    event_tx: &mpsc::Sender<XmppEvent>,
    pending_joins: &mut HashMap<String, Vec<RoomMember>>,
    pending_messages: &mut HashMap<String, Vec<XmppEvent>>,
    joined_rooms: &mut HashSet<String>,
)
{
    let msg = match stanza::muc::MucMessage::from_xml(xml)
    {
        Ok(m) => m,
        Err(e) =>
        {
            log::warn!("Failed to parse MUC message: {}", e);
            return;
        }
    };

    let (room, nick) = match msg.room_and_nick()
    {
        Some(v) => v,
        None => return,
    };

    if joined_rooms.contains(room)
    {
        if let Some(ref subject) = msg.subject
        {
            let _ = event_tx.send(XmppEvent::RoomSubject
            {
                room: room.to_string(),
                subject: subject.clone(),
            }).await;
        }

        if let Some(ref body) = msg.body
        {
            let delay = msg.delay.as_ref().map(|d| d.clone().into());
            let _ = event_tx.send(XmppEvent::RoomMessage
            {
                room: room.to_string(),
                nick: nick.to_string(),
                body: body.clone(),
                delay,
            }).await;
        }
    }
    else if pending_joins.contains_key(room)
    {
        let messages = pending_messages.entry(room.to_string()).or_default();

        if let Some(ref subject) = msg.subject
        {
            messages.push(XmppEvent::RoomSubject
            {
                room: room.to_string(),
                subject: subject.clone(),
            });
        }

        if let Some(ref body) = msg.body
        {
            let delay = msg.delay.as_ref().map(|d| d.clone().into());
            messages.push(XmppEvent::RoomMessage
            {
                room: room.to_string(),
                nick: nick.to_string(),
                body: body.clone(),
                delay,
            });
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::{ PendingIq, PendingIqSource };

    /// The client's own bare JID, as passed to the process_stanza harness
    /// in these tests.
    const OWN_BARE: &str = "romeo@montague.lit";

    #[test]
    fn parse_jid_strips_resource()
    {
        let (user, domain) = parse_jid("user@example.com/resource").unwrap();
        assert_eq!(user, "user");
        assert_eq!(domain, "example.com");
    }

    #[test]
    fn parse_jid_requires_at()
    {
        assert!(matches!(parse_jid("no-at-sign"), Err(XmppError::InvalidJid(_))));
    }

    #[test]
    fn peek_root_reads_name_and_type()
    {
        let (name, typ, _id, _from) = peek_root("<message type='chat' from='a@b'><body>hi</body></message>").unwrap();
        assert_eq!(name, "message");
        assert_eq!(typ.as_deref(), Some("chat"));
    }

    #[test]
    fn peek_root_reads_from()
    {
        let (_, _, id, from) = peek_root("<iq type='result' id='q1' from='room@muc.example'/>").unwrap();
        assert_eq!(id.as_deref(), Some("q1"));
        assert_eq!(from.as_deref(), Some("room@muc.example"));
    }

    #[test]
    fn peek_root_ignores_body_text()
    {
        // A body that contains markup-like text must not change the dispatch:
        // the root element is still a type='chat' message.
        let (name, typ, _id, _from) = peek_root(
            "<message type='chat' from='a@b'><body>look: type='groupchat'</body></message>"
        ).unwrap();
        assert_eq!(name, "message");
        assert_eq!(typ.as_deref(), Some("chat"));
    }

    #[test]
    fn peek_root_handles_self_closing()
    {
        let (name, typ, _id, _from) = peek_root("<presence type='unavailable'/>").unwrap();
        assert_eq!(name, "presence");
        assert_eq!(typ.as_deref(), Some("unavailable"));
    }

    #[test]
    fn peek_root_reads_iq_id()
    {
        let (name, typ, id, _from) = peek_root("<iq type='result' id='ping_1'/>").unwrap();
        assert_eq!(name, "iq");
        assert_eq!(typ.as_deref(), Some("result"));
        assert_eq!(id.as_deref(), Some("ping_1"));
    }

    /// Build a [`SharedWriter`] backed by a real loopback socket, returning the
    /// server end so a test can read back whatever the client task writes.
    async fn loopback_writer() -> (SharedWriter, tokio::net::TcpStream)
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, connected) = tokio::join!(listener.accept(), tokio::net::TcpStream::connect(addr));
        let server = accepted.unwrap().0;
        let (_reader, write_half) = tokio::io::split(connected.unwrap());
        let writer = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::tcp_stream::TcpWriter::Plain(write_half),
        ));
        return (writer, server);
    }

    /// A fresh, disabled stream-management state for tests that do not exercise
    /// XEP-0198.
    fn disabled_sm() -> SharedSmState
    {
        return std::sync::Arc::new(crate::SmState::new());
    }

    /// A fresh, empty registry of open MAM queries for tests that do not
    /// exercise XEP-0313.
    fn empty_mam_queries() -> PendingMamQueries
    {
        return std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
    }

    #[tokio::test]
    async fn iq_result_wakes_pending_caller()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();

        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (tx, rx) = tokio::sync::oneshot::channel();
        pending_iqs.lock().unwrap().insert("ping_1".to_string(), PendingIq { source: PendingIqSource::Impersonal, tx });

        let mam_queries = empty_mam_queries();
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));

        process_stanza(
            "<iq type='result' id='ping_1'/>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        // The caller receives the raw reply stanza so it can parse any payload.
        assert_eq!(rx.await.unwrap(), "<iq type='result' id='ping_1'/>");
        assert!(pending_iqs.lock().unwrap().is_empty());
    }

    /// Register a pending IQ reply channel with the given source rule,
    /// returning the receiving end.
    fn open_pending_iq(pending_iqs: &PendingIqs, id: &str, source: PendingIqSource)
        -> tokio::sync::oneshot::Receiver<String>
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        pending_iqs.lock().unwrap().insert(id.to_string(), PendingIq { source, tx });
        return rx;
    }

    #[tokio::test]
    async fn iq_reply_from_wrong_source_is_disregarded()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_pending_iq(&pending_iqs, "disco_12", PendingIqSource::Bare("alice@example.net".to_string()));

        // stanza ids are predictable, but a reply from an entity that was not
        // asked must not be able to complete the request.
        process_stanza(
            "<iq type='result' id='disco_12' from='evil@example.org'/>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(pending_iqs.lock().unwrap().contains_key("disco_12"));

        // The genuine reply still completes the request.
        process_stanza(
            "<iq type='result' id='disco_12' from='alice@example.net'/>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert_eq!(rx.try_recv().unwrap(), "<iq type='result' id='disco_12' from='alice@example.net'/>");
        assert!(pending_iqs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn impersonal_iq_reply_is_accepted_only_without_a_foreign_from()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        // A request to our own account/server is answered impersonally: a
        // reply without a from — or from our own bare JID — is genuine, while
        // a from belonging to anyone else is a spoofed id.
        let mut rx = open_pending_iq(&pending_iqs, "ping_2", PendingIqSource::Impersonal);

        process_stanza(
            "<iq type='result' id='ping_2'/>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert_eq!(rx.try_recv().unwrap(), "<iq type='result' id='ping_2'/>");

        let mut rx = open_pending_iq(&pending_iqs, "ping_3", PendingIqSource::Impersonal);

        process_stanza(
            "<iq type='error' id='ping_3' from='evil@example.org'/>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(pending_iqs.lock().unwrap().contains_key("ping_3"));
    }

    #[tokio::test]
    async fn disco_info_get_is_answered()
    {
        use tokio::io::AsyncReadExt;

        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));

        let (writer, mut server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        process_stanza(
            "<iq type='get' from='asker@example.com/x' id='q1'>\
             <query xmlns='http://jabber.org/protocol/disco#info'/></iq>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        let mut buf = vec![0u8; 4096];
        let n = server.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);

        assert!(response.contains("type='result'"), "got: {}", response);
        assert!(response.contains("to='asker@example.com/x'"), "got: {}", response);
        assert!(response.contains("id='q1'"), "got: {}", response);
        assert!(response.contains("<identity category='client' type='bot'"), "got: {}", response);
        assert!(response.contains("<feature var='http://jabber.org/protocol/disco#info'/>"), "got: {}", response);
    }

    #[tokio::test]
    async fn ping_get_is_answered_with_pong()
    {
        use tokio::io::AsyncReadExt;

        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));

        let (writer, mut server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        process_stanza(
            "<iq type='get' from='peer@example.com/x' id='p1'><ping xmlns='urn:xmpp:ping'/></iq>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        let mut buf = vec![0u8; 4096];
        let n = server.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);

        assert_eq!(response, "<iq type='result' to='peer@example.com/x' id='p1'/>");
    }

    #[tokio::test]
    async fn unhandled_get_is_ignored()
    {
        use tokio::io::AsyncReadExt;

        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));

        let (writer, mut server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        // A roster query is a get we do not answer here; nothing should be
        // written back.
        process_stanza(
            "<iq type='get' from='asker@example.com' id='r1'><query xmlns='jabber:iq:roster'/></iq>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        // No reply is sent, so a short read times out instead of returning data.
        let mut buf = vec![0u8; 64];
        let result = tokio::time::timeout(std::time::Duration::from_millis(100), server.read(&mut buf)).await;
        assert!(result.is_err(), "expected no response, but socket had data");
    }

    /// Drive `process_stanza` for a single frame with default state, returning
    /// the shared stream-management state it acted on so a test can inspect the
    /// counters.
    async fn process_with_sm(sm: &SharedSmState, writer: &SharedWriter, xml: &str)
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        process_stanza(
            xml,
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            writer,
            &local_disco,
            sm,
            &mam_queries,
            OWN_BARE,
        ).await;
    }

    #[tokio::test]
    async fn handled_stanzas_are_counted_when_sm_enabled()
    {
        let sm = disabled_sm();
        sm.enable();
        let (writer, _server) = loopback_writer().await;

        process_with_sm(&sm, &writer, "<presence from='a@b'/>").await;
        process_with_sm(&sm, &writer, "<message type='chat' from='a@b'><body>hi</body></message>").await;
        process_with_sm(&sm, &writer, "<iq type='result' id='x'/>").await;

        assert_eq!(sm.inbound_count(), 3);
    }

    #[tokio::test]
    async fn stanzas_are_not_counted_when_sm_disabled()
    {
        let sm = disabled_sm();
        let (writer, _server) = loopback_writer().await;

        process_with_sm(&sm, &writer, "<presence from='a@b'/>").await;

        assert_eq!(sm.inbound_count(), 0);
    }

    #[tokio::test]
    async fn ack_request_is_answered_with_handled_count()
    {
        use tokio::io::AsyncReadExt;

        let sm = disabled_sm();
        sm.enable();
        let (writer, mut server) = loopback_writer().await;

        // Handle two stanzas, then answer the server's <r/> with <a h='2'/>.
        process_with_sm(&sm, &writer, "<presence from='a@b'/>").await;
        process_with_sm(&sm, &writer, "<presence from='c@d'/>").await;
        process_with_sm(&sm, &writer, "<r xmlns='urn:xmpp:sm:3'/>").await;

        let mut buf = vec![0u8; 128];
        let n = server.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);

        assert_eq!(response, "<a xmlns='urn:xmpp:sm:3' h='2'/>");
        // The <r/> itself is a control element and is not counted as a stanza.
        assert_eq!(sm.inbound_count(), 2);
    }

    #[tokio::test]
    async fn presence_with_caps_emits_event()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let (writer, _server) = loopback_writer().await;
        let mam_queries = empty_mam_queries();

        process_stanza(
            "<presence from='romeo@montague.lit/orchard'>\
             <c xmlns='http://jabber.org/protocol/caps' hash='sha-1' \
             node='http://code.google.com/p/exodus' ver='QgayPKawpkPSDYmwT/WM94uAlu0='/>\
             </presence>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        match event_rx.try_recv()
        {
            Ok(XmppEvent::EntityCapabilities { from, node, ver, hash }) =>
            {
                assert_eq!(from, "romeo@montague.lit/orchard");
                assert_eq!(node, "http://code.google.com/p/exodus");
                assert_eq!(ver, "QgayPKawpkPSDYmwT/WM94uAlu0=");
                assert_eq!(hash.as_deref(), Some("sha-1"));
            }
            other => panic!("expected EntityCapabilities event, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn presence_without_caps_emits_no_caps_event()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let (writer, _server) = loopback_writer().await;
        let mam_queries = empty_mam_queries();

        // A bare presence with no <c/> must not produce an EntityCapabilities event.
        process_stanza(
            "<presence from='a@b/c'/>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn direct_message_surfaces_delay()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let (writer, _server) = loopback_writer().await;
        let mam_queries = empty_mam_queries();

        // A one-to-one message stored while offline carries an XEP-0203 delay
        // describing when and by whom it was held.
        process_stanza(
            "<message type='chat' from='alice@example.com'>\
             <body>Offline message</body>\
             <delay xmlns='urn:xmpp:delay' from='example.com' \
             stamp='2025-01-01T12:00:00Z'>Offline Storage</delay>\
             </message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        match event_rx.try_recv()
        {
            Ok(XmppEvent::DirectMessage { from, body, delay }) =>
            {
                assert_eq!(from, "alice@example.com");
                assert_eq!(body, "Offline message");
                let delay = delay.expect("expected delay information");
                assert_eq!(delay.stamp.as_deref(), Some("2025-01-01T12:00:00Z"));
                assert_eq!(delay.from.as_deref(), Some("example.com"));
                assert_eq!(delay.reason.as_deref(), Some("Offline Storage"));
            }
            other => panic!("expected DirectMessage event, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn direct_message_without_delay_has_none()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let (writer, _server) = loopback_writer().await;
        let mam_queries = empty_mam_queries();

        // A live message carries no <delay/>, so its delay field is absent.
        process_stanza(
            "<message type='chat' from='alice@example.com'><body>Hi</body></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        match event_rx.try_recv()
        {
            Ok(XmppEvent::DirectMessage { delay, .. }) => assert!(delay.is_none()),
            other => panic!("expected DirectMessage event, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn incoming_ack_updates_last_ack()
    {
        let sm = disabled_sm();
        sm.enable();
        let (writer, _server) = loopback_writer().await;

        process_with_sm(&sm, &writer, "<a xmlns='urn:xmpp:sm:3' h='5'/>").await;

        assert_eq!(sm.last_ack(), 5);
        // An <a/> is a control element, not a counted stanza.
        assert_eq!(sm.inbound_count(), 0);
    }

    /// Register an open MAM query sink and process a stanza, returning the
    /// receiving end of the query's result stream.
    ///
    /// `own_archive` mirrors `MamQuerySink::own_archive`: once `true`, results
    /// without a `from` are accepted for this query.
    fn open_mam_query(mam_queries: &PendingMamQueries, queryid: &str, archive: &str, own_archive: bool)
        -> tokio::sync::mpsc::UnboundedReceiver<crate::MamArchivedMessage>
    {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        mam_queries.lock().unwrap().insert(
            queryid.to_string(),
            crate::MamQuerySink { archive: archive.to_string(), own_archive, tx },
        );
        return rx;
    }

    #[tokio::test]
    async fn mam_result_is_routed_to_open_query()
    {
        let (event_tx, mut _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_mam_query(&mam_queries, "mamq_1", "juliet@capulet.lit", false);

        // Example 3: an archive result for the open query. The `from` matches
        // the queried archive so the §8.2 source check lets it through.
        process_stanza(
            "<message id='aeb213' from='juliet@capulet.lit'>\
             <result xmlns='urn:xmpp:mam:2' queryid='mamq_1' id='28482-98726-73623'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>\
             <message xmlns='jabber:client' from='romeo@montague.lit/orchard' \
             to='juliet@capulet.lit' type='chat'>\
             <body>Call me but love</body>\
             </message></forwarded></result></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        let msg = rx.try_recv().unwrap();
        assert_eq!(msg.id, "28482-98726-73623");
        assert_eq!(msg.queryid.as_deref(), Some("mamq_1"));
        assert_eq!(msg.archive.as_deref(), Some("juliet@capulet.lit"));
        assert_eq!(msg.from.as_deref(), Some("romeo@montague.lit/orchard"));
        assert_eq!(msg.body.as_deref(), Some("Call me but love"));
        assert_eq!(msg.message_type.as_deref(), Some("chat"));
        assert_eq!(msg.delay.as_ref().unwrap().stamp.as_deref(), Some("2010-07-10T23:08:25Z"));

        // And no DirectMessage event was emitted for it.
        assert!(matches!(_event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn mam_result_from_wrong_archive_is_disregarded()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_mam_query(&mam_queries, "mamq_2", "juliet@capulet.lit", false);

        // §8.2: the from does not match the queried archive, so the result
        // must be disregarded rather than delivered.
        process_stanza(
            "<message from='evil@montague.lit'>\
             <result xmlns='urn:xmpp:mam:2' queryid='mamq_2' id='spoofed'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <message xmlns='jabber:client' from='a@b'><body> injections</body></message>\
             </forwarded></result></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn mam_result_without_open_query_is_disregarded()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        // A result for a queryid nothing is waiting on.
        process_stanza(
            "<message>\
             <result xmlns='urn:xmpp:mam:2' queryid='unknown' id='orphan'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <message xmlns='jabber:client' from='a@b'><body>stale</body></message>\
             </forwarded></result></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn fin_reply_closes_mam_result_stream()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_mam_query(&mam_queries, "mamq_3", "juliet@capulet.lit", false);

        // One result, then the closing <fin/> iq, which carries the same id
        // as the queryid. Both stanzas come from the queried archive itself.
        let xml =
            "<message from='juliet@capulet.lit'>\
             <result xmlns='urn:xmpp:mam:2' queryid='mamq_3' id='uid1'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <message xmlns='jabber:client' from='a@b'><body>one</body></message>\
             </forwarded></result></message>";
        process_stanza(
            xml,
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        process_stanza(
            "<iq type='result' id='mamq_3' from='juliet@capulet.lit'>\
             <fin xmlns='urn:xmpp:mam:2' complete='true'>\
             <set xmlns='http://jabber.org/protocol/rsm'>\
             <first index='0'>uid1</first><last>uid1</last>\
             </set></fin></iq>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        // The result buffered before the fin is still delivered, after which
        // the stream is closed.
        assert_eq!(rx.try_recv().unwrap().id, "uid1");
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        ));
        // The sink was cleaned up.
        assert!(mam_queries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mam_result_from_resource_qualified_sender_is_disregarded()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_mam_query(&mam_queries, "mamq_4", "coven@chat.shakespeare.lit", false);

        // A MUC archive is queried by its bare JID, but the result claims to
        // come from a resource-qualified sender — e.g. an occupant's payload
        // reflected by the room with a guessed queryid. The bare JID matching
        // the archive is not enough: only the exact bare archive sender is.
        process_stanza(
            "<message from='coven@chat.shakespeare.lit/firstwitch'>\
             <result xmlns='urn:xmpp:mam:2' queryid='mamq_4' id='spoofed'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <message xmlns='jabber:client' from='another@b'><body> injection</body></message>\
             </forwarded></result></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        // The query is still open for the genuine results.
        assert!(mam_queries.lock().unwrap().contains_key("mamq_4"));
    }

    #[tokio::test]
    async fn mam_result_without_from_is_disregarded_for_a_queried_archive()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_mam_query(&mam_queries, "mamq_5", "coven@chat.shakespeare.lit", false);

        // An explicitly queried archive always sends results from its bare
        // JID; a result without any from cannot be source-checked and is
        // disregarded.
        process_stanza(
            "<message><result xmlns='urn:xmpp:mam:2' queryid='mamq_5' id='anonym'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <message xmlns='jabber:client' from='a@b'><body>unattributed</body></message>\
             </forwarded></result></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(mam_queries.lock().unwrap().contains_key("mamq_5"));
    }

    #[tokio::test]
    async fn mam_result_without_from_is_accepted_for_own_archive()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        // The implicit own archive answers impersonally, so a result without
        // a from is genuine there.
        let mut rx = open_mam_query(&mam_queries, "mamq_6", OWN_BARE, true);

        process_stanza(
            "<message><result xmlns='urn:xmpp:mam:2' queryid='mamq_6' id='28482-98726-73623'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
             <message xmlns='jabber:client' from='romeo@montague.lit/orchard' \
             to='juliet@capulet.lit' type='chat'>\
             <body>impression of a quote</body>\
             </message></forwarded></result></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        let msg = rx.try_recv().unwrap();
        assert_eq!(msg.id, "28482-98726-73623");
        // The impersonal result carries no from, so the archived message's
        // archive field is unset; the query still delivered it because the
        // own-archive query accepts from-less results.
        assert_eq!(msg.archive, None);
    }

    #[tokio::test]
    async fn forged_fin_from_wrong_source_does_not_close_query()
    {
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        let mut rx = open_mam_query(&mam_queries, "mamq_7", "coven@chat.shakespeare.lit", false);
        let mut fin_rx = open_pending_iq(
            &pending_iqs,
            "mamq_7",
            PendingIqSource::Exact("coven@chat.shakespeare.lit".to_string()),
        );

        // A closing reply from the archive itself terminates the query, but a
        // resource-qualified sender claiming the same JID must not: the
        // stream stays open and the waiting caller is not handed a forged fin.
        process_stanza(
            "<iq type='result' id='mamq_7' from='coven@chat.shakespeare.lit/firstwitch'>\
             <fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            fin_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(mam_queries.lock().unwrap().contains_key("mamq_7"));

        // The genuine closer (exact bare JID) still completes everything.
        process_stanza(
            "<iq type='result' id='mamq_7' from='coven@chat.shakespeare.lit'>\
             <fin xmlns='urn:xmpp:mam:2' complete='true'>\
             <set xmlns='http://jabber.org/protocol/rsm'>\
             <last>last-uid</last></set></fin></iq>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(fin_rx.try_recv().unwrap().contains("from='coven@chat.shakespeare.lit'"));
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(mam_queries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn chat_message_mentioning_mam_namespace_still_dispatches()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        // The MAM pre-check triggers on the namespace in the body text, but
        // the stanza is a normal chat message and must be dispatched as one.
        process_stanza(
            "<message type='chat' from='alice@example.com'>\
             <body>See urn:xmpp:mam:2 for the archive spec</body></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        match event_rx.try_recv()
        {
            Ok(XmppEvent::DirectMessage { from, body, .. }) =>
            {
                assert_eq!(from, "alice@example.com");
                assert_eq!(body, "See urn:xmpp:mam:2 for the archive spec");
            }
            other => panic!("expected DirectMessage event, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn untyped_non_mam_message_is_ignored()
    {
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut pending_joins = HashMap::new();
        let mut pending_messages = HashMap::new();
        let mut joined_rooms = HashSet::new();
        let pending_iqs: PendingIqs = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (writer, _server) = loopback_writer().await;
        let local_disco: LocalDiscoState = std::sync::Arc::new(std::sync::Mutex::new(crate::LocalDisco::default()));
        let mam_queries = empty_mam_queries();

        // Untyped messages that are not MAM results carry nothing for us.
        process_stanza(
            "<message from='alice@example.com'>\
             <composing xmlns='http://jabber.org/protocol/chatstates'/></message>",
            &event_tx,
            &mut pending_joins,
            &mut pending_messages,
            &mut joined_rooms,
            &pending_iqs,
            &writer,
            &local_disco,
            &disabled_sm(),
            &mam_queries,
            OWN_BARE,
        ).await;

        assert!(matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }
}
