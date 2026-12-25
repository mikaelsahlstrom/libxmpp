use super::Stanza;
use super::delay::Delay;
use crate::MamPage;
use crate::MamPageBefore;
use crate::MamQueryParams;
use serde::Deserialize;

/// The [XEP-0313](https://xmpp.org/extensions/xep-0313.html) namespace for
/// Message Archive Management.
pub(crate) const MAM_NS: &str = "urn:xmpp:mam:2";

/// The XEP-0313 `#extended` disco feature an entity advertises when it
/// additionally supports the `before-id`, `after-id` and `ids` form fields,
/// flipped pages, and archive metadata queries.
pub(crate) const MAM_EXTENDED_NS: &str = "urn:xmpp:mam:2#extended";

/// The [XEP-0004](https://xmpp.org/extensions/xep-0004.html) data-form
/// namespace carrying the query filters.
const DATA_FORM_NS: &str = "jabber:x:data";

/// The [XEP-0059](https://xmpp.org/extensions/xep-0059.html) Result Set
/// Management namespace carrying the paging parameters.
const RSM_NS: &str = "http://jabber.org/protocol/rsm";

/// An outgoing XEP-0313 archive query (`<iq type='set'>`).
///
/// Serialises to `<iq type='set' to='...' id='...'><query
/// xmlns='urn:xmpp:mam:2' queryid='...'>...</query></iq>` where the payload
/// holds the filter data form, the RSM paging set, and the flip-page request —
/// each only when configured. The `queryid` is echoed by the server on every
/// result message so the results can be matched back to this query.
pub struct MamQueryRequest
{
    id: String,
    to: Option<String>,
    queryid: String,
    params: MamQueryParams,
}

impl MamQueryRequest
{
    pub fn new(id: String, to: Option<String>, queryid: String, params: MamQueryParams) -> Self
    {
        return Self
        {
            id,
            to,
            queryid,
            params,
        };
    }
}

impl Stanza for MamQueryRequest
{
    fn to_xml(&self) -> String
    {
        let mut query_attrs = format!(" queryid='{}'", quick_xml::escape::escape(&self.queryid));
        if let Some(node) = &self.params.node
        {
            query_attrs.push_str(&format!(" node='{}'", quick_xml::escape::escape(node)));
        }

        let mut inner = String::new();
        if let Some(form) = build_submit_form(&self.params)
        {
            inner.push_str(&form);
        }
        if let Some(page) = &self.params.page
        {
            inner.push_str(&rsm_set_xml(page));
        }
        if self.params.flip_page
        {
            inner.push_str("<flip-page/>");
        }

        let to_attr = match &self.to
        {
            Some(to) => format!(" to='{}'", quick_xml::escape::escape(to)),
            None => String::new(),
        };

        return match inner.is_empty()
        {
            true => format!(
                "<iq type='set'{} id='{}'><query xmlns='{}'{}/></iq>",
                to_attr,
                quick_xml::escape::escape(&self.id),
                MAM_NS,
                query_attrs
            ),
            false => format!(
                "<iq type='set'{} id='{}'><query xmlns='{}'{}>{}</query></iq>",
                to_attr,
                quick_xml::escape::escape(&self.id),
                MAM_NS,
                query_attrs,
                inner
            ),
        };
    }
}

/// Build the XEP-0004 data form carrying the query filters, or `None` when no
/// filter is set (a bare `<query/>` matches everything).
fn build_submit_form(params: &MamQueryParams) -> Option<String>
{
    let mut fields = String::new();

    let mut push_field = |var: &str, values: &[String]|
    {
        if values.is_empty()
        {
            return;
        }
        fields.push_str(&format!("<field var='{}'>", quick_xml::escape::escape(var)));
        for value in values
        {
            fields.push_str(&format!("<value>{}</value>", quick_xml::escape::escape(value)));
        }
        fields.push_str("</field>");
    };

    for (var, value) in
    [
        ("with", &params.with),
        ("start", &params.start),
        ("end", &params.end),
        ("before-id", &params.before_id),
        ("after-id", &params.after_id),
    ]
    {
        push_field(var, match value
        {
            Some(v) => std::slice::from_ref(v),
            None => &[],
        });
    }
    push_field("ids", &params.ids);
    if let Some(include) = params.include_groupchat
    {
        push_field("include-groupchat", &[include.to_string()]);
    }

    if fields.is_empty()
    {
        return None;
    }

    return Some(format!(
        "<x xmlns='{}' type='submit'>\
         <field var='FORM_TYPE' type='hidden'><value>{}</value></field>{}\
         </x>",
        DATA_FORM_NS, MAM_NS, fields
    ));
}

/// Build the XEP-0059 `<set/>` element for a page request.
fn rsm_set_xml(page: &MamPage) -> String
{
    let mut inner = String::new();
    if let Some(max) = page.max
    {
        inner.push_str(&format!("<max>{}</max>", max));
    }
    if let Some(after) = &page.after
    {
        inner.push_str(&format!("<after>{}</after>", quick_xml::escape::escape(after)));
    }
    match &page.before
    {
        Some(MamPageBefore::LastPage) => inner.push_str("<before/>"),
        Some(MamPageBefore::Id(id)) =>
        {
            inner.push_str(&format!("<before>{}</before>", quick_xml::escape::escape(id)));
        }
        None => {}
    }

    return format!("<set xmlns='{}'>{}</set>", RSM_NS, inner);
}

/// An outgoing request for the query form fields an archive supports
/// (XEP-0313 §4.1.5).
///
/// Serialises to `<iq type='get' to='...' id='...'><query
/// xmlns='urn:xmpp:mam:2'/></iq>`.
pub struct MamFormRequest
{
    id: String,
    to: Option<String>,
}

impl MamFormRequest
{
    pub fn new(id: String, to: Option<String>) -> Self
    {
        return Self { id, to };
    }
}

impl Stanza for MamFormRequest
{
    fn to_xml(&self) -> String
    {
        return format!(
            "<iq type='get'{} id='{}'><query xmlns='{}'/></iq>",
            match &self.to
            {
                Some(to) => format!(" to='{}'", quick_xml::escape::escape(to)),
                None => String::new(),
            },
            quick_xml::escape::escape(&self.id),
            MAM_NS
        );
    }
}

/// An outgoing archive metadata request (XEP-0313 §5).
///
/// Serialises to `<iq type='get' to='...' id='...'><metadata
/// xmlns='urn:xmpp:mam:2'/></iq>`. Requires the archive to advertise
/// `urn:xmpp:mam:2#extended`.
pub struct MamMetadataRequest
{
    id: String,
    to: Option<String>,
}

impl MamMetadataRequest
{
    pub fn new(id: String, to: Option<String>) -> Self
    {
        return Self { id, to };
    }
}

impl Stanza for MamMetadataRequest
{
    fn to_xml(&self) -> String
    {
        return format!(
            "<iq type='get'{} id='{}'><metadata xmlns='{}'/></iq>",
            match &self.to
            {
                Some(to) => format!(" to='{}'", quick_xml::escape::escape(to)),
                None => String::new(),
            },
            quick_xml::escape::escape(&self.id),
            MAM_NS
        );
    }
}

/// A parsed message stanza carrying an archive result (XEP-0313 §4.2).
///
/// `result.xmlns` is captured so routing can verify it really is a MAM result
/// before treating the stanza differently from a normal message.
#[derive(Deserialize, Debug)]
#[serde(rename = "message")]
pub struct MamResultMessage
{
    #[serde(rename = "@from", default)]
    pub from: Option<String>,
    #[serde(rename = "@to", default)]
    pub to: Option<String>,
    pub result: MamResult,
}

impl MamResultMessage
{
    pub fn from_xml(xml: &str) -> Result<Self, String>
    {
        return quick_xml::de::from_str(xml).map_err(|e| e.to_string());
    }
}

/// The `<result/>` element: the archive UID and, echoing the initiating
/// query, the `queryid`.
#[derive(Deserialize, Debug)]
pub struct MamResult
{
    #[serde(rename = "@xmlns")]
    pub xmlns: String,
    #[serde(rename = "@queryid", default)]
    pub queryid: Option<String>,
    #[serde(rename = "@id")]
    pub id: String,
    pub forwarded: MamForwarded,
}

/// The `<forwarded/>` wrapper (XEP-0297) holding the archival timestamp and
/// the original message.
#[derive(Deserialize, Debug)]
pub struct MamForwarded
{
    #[serde(default)]
    pub delay: Option<Delay>,
    #[serde(default)]
    pub message: Option<MamForwardedMessage>,
}

/// The archived message stanza itself. Elements we do not surface (e.g. the
/// MUC `muc#user` extension, chat states) are ignored; `delay` is captured in
/// case a server places it inside the message instead of the wrapper.
#[derive(Deserialize, Debug)]
#[serde(rename = "message")]
pub struct MamForwardedMessage
{
    #[serde(rename = "@from", default)]
    pub from: Option<String>,
    #[serde(rename = "@to", default)]
    pub to: Option<String>,
    #[serde(rename = "@id", default)]
    pub id: Option<String>,
    #[serde(rename = "@type", default)]
    pub message_type: Option<String>,
    #[serde(default)]
    pub body: Vec<MamText>,
    #[serde(default)]
    pub subject: Vec<MamText>,
    #[serde(default)]
    pub delay: Option<Delay>,
    #[serde(rename = "stanza-id", default)]
    pub stanza_id: Option<MamStanzaId>,
}

/// A `<body>` or `<subject>` element from an archived message, with its
/// language if tagged.
///
/// A message may legitimately carry several of these — one per
/// `xml:lang` alternative (RFC 6121 §8.5.2.2.1) — so both are parsed as a
/// sequence; the consuming [`MamArchivedMessage`](crate::MamArchivedMessage)
/// selects one for its convenience `body`/`subject` fields.
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
pub struct MamText
{
    #[serde(rename = "@xml:lang", default)]
    pub lang: Option<String>,
    #[serde(rename = "$text", default)]
    pub text: String,
}

/// A XEP-0359 stanza ID on the archived message, identifying where the
/// server stored it. Note the archive UID on the `<result/>` wrapper is the
/// authoritative one.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct MamStanzaId
{
    #[serde(rename = "@by", default)]
    pub by: Option<String>,
    #[serde(rename = "@id", default)]
    pub id: Option<String>,
}

/// A parsed reply `<iq>` to an archive query, carrying the final
/// `<fin/>` element that terminates the result stream.
#[derive(Deserialize, Debug)]
#[serde(rename = "iq")]
pub struct MamFinResult
{
    #[serde(rename = "@type")]
    pub iq_type: String,
    pub fin: Option<MamFin>,
}

impl MamFinResult
{
    pub fn from_xml(xml: &str) -> Result<Self, String>
    {
        return quick_xml::de::from_str(xml).map_err(|e| e.to_string());
    }
}

/// The `<fin/>` element: RSM summary of the returned page plus the
/// `complete` and `stable` flags.
#[derive(Deserialize, Debug, Default)]
pub struct MamFin
{
    #[serde(rename = "@complete", default)]
    pub complete: bool,
    #[serde(rename = "@stable", default)]
    pub stable: Option<bool>,
    #[serde(default)]
    pub set: Option<RsmResultSet>,
}

/// The XEP-0059 `<set/>` summary in a `<fin/>`.
#[derive(Deserialize, Debug, Default)]
pub struct RsmResultSet
{
    #[serde(default)]
    pub first: Option<RsmFirst>,
    #[serde(default)]
    pub last: Option<String>,
    #[serde(default)]
    pub count: Option<u32>,
}

/// The `<first/>` element: the UID of the first result in the page, with the
/// optional global `index` into the full result set.
#[derive(Deserialize, Debug, Default)]
pub struct RsmFirst
{
    #[serde(rename = "@index", default)]
    pub index: Option<u32>,
    #[serde(rename = "$text", default)]
    pub id: Option<String>,
}

/// A parsed reply to a [`MamFormRequest`]: the data form listing the query
/// fields the archive supports.
#[derive(Deserialize, Debug)]
#[serde(rename = "iq")]
pub struct MamFieldsResult
{
    #[serde(rename = "@type")]
    pub iq_type: String,
    pub query: Option<MamFieldsQuery>,
}

impl MamFieldsResult
{
    pub fn from_xml(xml: &str) -> Result<Self, String>
    {
        return quick_xml::de::from_str(xml).map_err(|e| e.to_string());
    }
}

#[derive(Deserialize, Debug, Default)]
pub struct MamFieldsQuery
{
    #[serde(default)]
    pub x: Option<MamFormData>,
}

/// A XEP-0004 data form (the archive's supported-fields response).
#[derive(Deserialize, Debug, Default)]
pub struct MamFormData
{
    #[serde(rename = "@type", default)]
    pub form_type: Option<String>,
    #[serde(rename = "field", default)]
    pub fields: Vec<MamFormField>,
}

/// One `<field/>` of the supported-fields form.
#[derive(Deserialize, Debug)]
pub struct MamFormField
{
    #[serde(rename = "@var")]
    pub var: String,
    #[serde(rename = "@type", default)]
    pub field_type: Option<String>,
    #[serde(rename = "value", default)]
    pub values: Vec<String>,
}

/// A parsed reply to a [`MamMetadataRequest`].
#[derive(Deserialize, Debug)]
#[serde(rename = "iq")]
pub struct MamMetadataResult
{
    #[serde(rename = "@type")]
    pub iq_type: String,
    pub metadata: Option<MamMetadata>,
}

impl MamMetadataResult
{
    pub fn from_xml(xml: &str) -> Result<Self, String>
    {
        return quick_xml::de::from_str(xml).map_err(|e| e.to_string());
    }
}

/// The `<metadata/>` element. For an empty archive both children are absent.
#[derive(Deserialize, Debug, Default)]
pub struct MamMetadata
{
    #[serde(default)]
    pub start: Option<MamMetadataItem>,
    #[serde(default)]
    pub end: Option<MamMetadataItem>,
}

/// The first or last message of the archive.
#[derive(Deserialize, Debug)]
pub struct MamMetadataItem
{
    /// The archive UID of the message.
    #[serde(rename = "@id", default)]
    pub id: Option<String>,
    /// The XEP-0082 timestamp of the message.
    #[serde(rename = "@timestamp", default)]
    pub timestamp: Option<String>,
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn outgoing_query_minimal()
    {
        let req = MamQueryRequest::new("mam_1".to_string(), None, "mam_1".to_string(), MamQueryParams::default());
        assert_eq!(
            req.to_xml(),
            "<iq type='set' id='mam_1'><query xmlns='urn:xmpp:mam:2' queryid='mam_1'/></iq>"
        );
    }

    #[test]
    fn outgoing_query_to_room()
    {
        let req = MamQueryRequest::new(
            "mam_2".to_string(),
            Some("room@conference.example.com".to_string()),
            "mam_2".to_string(),
            MamQueryParams::default(),
        );
        assert_eq!(
            req.to_xml(),
            "<iq type='set' to='room@conference.example.com' id='mam_2'>\
             <query xmlns='urn:xmpp:mam:2' queryid='mam_2'/></iq>"
        );
    }

    #[test]
    fn outgoing_query_with_filters()
    {
        // Example 6/7/10 of the XEP combined: every defined form field.
        let params = MamQueryParams
        {
            with: Some("juliet@capulet.lit".to_string()),
            start: Some("2010-06-07T00:00:00Z".to_string()),
            end: Some("2010-07-07T13:23:54Z".to_string()),
            after_id: Some("28482-98726-73623".to_string()),
            before_id: Some("09af3-cc343-b409f".to_string()),
            ids: vec!["a".to_string(), "b".to_string()],
            include_groupchat: Some(true),
            ..Default::default()
        };
        let req = MamQueryRequest::new("q1".to_string(), None, "q1".to_string(), params);
        assert_eq!(
            req.to_xml(),
            "<iq type='set' id='q1'><query xmlns='urn:xmpp:mam:2' queryid='q1'>\
             <x xmlns='jabber:x:data' type='submit'>\
             <field var='FORM_TYPE' type='hidden'><value>urn:xmpp:mam:2</value></field>\
             <field var='with'><value>juliet@capulet.lit</value></field>\
             <field var='start'><value>2010-06-07T00:00:00Z</value></field>\
             <field var='end'><value>2010-07-07T13:23:54Z</value></field>\
             <field var='before-id'><value>09af3-cc343-b409f</value></field>\
             <field var='after-id'><value>28482-98726-73623</value></field>\
             <field var='ids'><value>a</value><value>b</value></field>\
             <field var='include-groupchat'><value>true</value></field>\
             </x></query></iq>"
        );
    }

    #[test]
    fn outgoing_query_with_rsm_and_flip()
    {
        // Example 24: paging after a known UID with a page limit, flipped.
        let params = MamQueryParams
        {
            start: Some("2010-08-07T00:00:00Z".to_string()),
            page: Some(MamPage
            {
                max: Some(10),
                after: Some("09af3-cc343-b409f".to_string()),
                before: None,
            }),
            flip_page: true,
            ..Default::default()
        };
        let req = MamQueryRequest::new("q2".to_string(), None, "q2".to_string(), params);
        assert_eq!(
            req.to_xml(),
            "<iq type='set' id='q2'><query xmlns='urn:xmpp:mam:2' queryid='q2'>\
             <x xmlns='jabber:x:data' type='submit'>\
             <field var='FORM_TYPE' type='hidden'><value>urn:xmpp:mam:2</value></field>\
             <field var='start'><value>2010-08-07T00:00:00Z</value></field>\
             </x>\
             <set xmlns='http://jabber.org/protocol/rsm'>\
             <max>10</max><after>09af3-cc343-b409f</after>\
             </set><flip-page/></query></iq>"
        );
    }

    #[test]
    fn outgoing_query_last_page()
    {
        // Example 23: an empty <before/> asks for the page at the end.
        let params = MamQueryParams
        {
            page: Some(MamPage
            {
                max: Some(10),
                after: None,
                before: Some(MamPageBefore::LastPage),
            }),
            ..Default::default()
        };
        let req = MamQueryRequest::new("q3".to_string(), None, "q3".to_string(), params);
        assert!(req.to_xml().contains(
            "<set xmlns='http://jabber.org/protocol/rsm'><max>10</max><before/></set>"
        ));
    }

    #[test]
    fn outgoing_query_before_id()
    {
        let params = MamQueryParams
        {
            page: Some(MamPage
            {
                max: Some(10),
                after: None,
                before: Some(MamPageBefore::Id("09af3-cc343-b409f".to_string())),
            }),
            ..Default::default()
        };
        let req = MamQueryRequest::new("q4".to_string(), None, "q4".to_string(), params);
        assert!(req.to_xml().contains(
            "<set xmlns='http://jabber.org/protocol/rsm'><max>10</max>\
             <before>09af3-cc343-b409f</before></set>"
        ));
    }

    #[test]
    fn outgoing_query_escapes_values()
    {
        let params = MamQueryParams
        {
            with: Some("room@conf.example.com/nick<1>".to_string()),
            ..Default::default()
        };
        let req = MamQueryRequest::new("q5".to_string(), None, "q5".to_string(), params);
        assert!(req.to_xml().contains("<value>room@conf.example.com/nick&lt;1&gt;</value>"));
    }

    #[test]
    fn form_request_with_and_without_to()
    {
        let req = MamFormRequest::new("form1".to_string(), None);
        assert_eq!(
            req.to_xml(),
            "<iq type='get' id='form1'><query xmlns='urn:xmpp:mam:2'/></iq>"
        );

        let req = MamFormRequest::new("form2".to_string(), Some("room@conference.example.com".to_string()));
        assert_eq!(
            req.to_xml(),
            "<iq type='get' to='room@conference.example.com' id='form2'>\
             <query xmlns='urn:xmpp:mam:2'/></iq>"
        );
    }

    #[test]
    fn metadata_request_to_xml()
    {
        // Example 25.
        let req = MamMetadataRequest::new("jui8921rr9".to_string(), None);
        assert_eq!(
            req.to_xml(),
            "<iq type='get' id='jui8921rr9'><metadata xmlns='urn:xmpp:mam:2'/></iq>"
        );
    }

    #[test]
    fn parse_result_message()
    {
        // Example 3: a user-archive result.
        let xml = "<message id='aeb213' to='juliet@capulet.lit/chamber'>\
            <result xmlns='urn:xmpp:mam:2' queryid='f27' id='28482-98726-73623'>\
            <forwarded xmlns='urn:xmpp:forward:0'>\
            <delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>\
            <message xmlns='jabber:client' from='witch@shakespeare.lit' to='macbeth@shakespeare.lit'>\
            <body>Hail to thee</body>\
            </message>\
            </forwarded></result></message>";

        let msg = MamResultMessage::from_xml(xml).unwrap();
        assert_eq!(msg.from, None);
        assert_eq!(msg.result.xmlns, MAM_NS);
        assert_eq!(msg.result.queryid.as_deref(), Some("f27"));
        assert_eq!(msg.result.id, "28482-98726-73623");

        let forwarded = &msg.result.forwarded;
        assert_eq!(forwarded.delay.as_ref().unwrap().stamp.as_deref(), Some("2010-07-10T23:08:25Z"));
        let message = forwarded.message.as_ref().unwrap();
        assert_eq!(message.from.as_deref(), Some("witch@shakespeare.lit"));
        assert_eq!(message.to.as_deref(), Some("macbeth@shakespeare.lit"));
        assert_eq!(message.body, [MamText { lang: None, text: "Hail to thee".to_string() }]);
        assert_eq!(message.message_type, None);
    }

    #[test]
    fn parse_muc_result_message()
    {
        // Example 27: a MUC archive result, with the muc#user extension the
        // client is free to ignore.
        let xml = "<message id='iasd207' from='coven@chat.shakespeare.lit' to='hag66@shakespeare.lit/pda'>\
            <result xmlns='urn:xmpp:mam:2' queryid='g27' id='78527-06716-51603'>\
            <forwarded xmlns='urn:xmpp:forward:0'>\
            <delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/>\
            <message xmlns='jabber:client' \
            from='coven@chat.shakespeare.lit/firstwitch' \
            id='162BEBB1-F6DB-4D9A-9BD8-CFDCC801A0B2' type='groupchat'>\
            <body>Thrice and once the hedge-pig whined.</body>\
            <x xmlns='http://jabber.org/protocol/muc#user'>\
            <item affiliation='admin' jid='wiccarocks@shakespeare.lit' role='participant'/>\
            </x>\
            </message>\
            </forwarded></result></message>";

        let msg = MamResultMessage::from_xml(xml).unwrap();
        assert_eq!(msg.from.as_deref(), Some("coven@chat.shakespeare.lit"));
        assert_eq!(msg.result.id, "78527-06716-51603");

        let message = msg.result.forwarded.message.as_ref().unwrap();
        assert_eq!(message.message_type.as_deref(), Some("groupchat"));
        assert_eq!(message.id.as_deref(), Some("162BEBB1-F6DB-4D9A-9BD8-CFDCC801A0B2"));
        assert_eq!(message.body, [MamText { lang: None, text: "Thrice and once the hedge-pig whined.".to_string() }]);
        assert_eq!(message.stanza_id, None);
    }

    #[test]
    fn parse_result_with_repeated_language_bodies()
    {
        // Multiple <body/> (and <subject/>) elements with different xml:lang
        // values are a valid message form (RFC 6121 §8.5.2.2.1): they must
        // deserialize as a sequence rather than fail on duplicates.
        let xml = "<message from='juliet@capulet.lit'>\
            <result xmlns='urn:xmpp:mam:2' queryid='q1' id='multilingual'>\
            <forwarded xmlns='urn:xmpp:forward:0'>\
            <message xmlns='jabber:client' from='a@b' type='chat'>\
            <subject xml:lang='de'>Betreff</subject>\
            <subject>Fallback subject</subject>\
            <body xml:lang='de'>Hallo</body>\
            <body xml:lang='en'>Hello</body>\
            </message></forwarded></result></message>";

        let msg = MamResultMessage::from_xml(xml).unwrap();
        let message = msg.result.forwarded.message.as_ref().unwrap();
        assert_eq!(message.body, vec![
            MamText { lang: Some("de".to_string()), text: "Hallo".to_string() },
            MamText { lang: Some("en".to_string()), text: "Hello".to_string() },
        ]);
        assert_eq!(message.subject, vec![
            MamText { lang: Some("de".to_string()), text: "Betreff".to_string() },
            MamText { lang: None, text: "Fallback subject".to_string() },
        ]);
    }

    #[test]
    fn parse_result_with_stanza_id()
    {
        // Example 1 shows the server stamping <stanza-id/> on archived
        // messages; it MAY also appear inside the forwarded copy.
        let xml = "<message><result xmlns='urn:xmpp:mam:2' queryid='q1' id='28482-98726-73623'>\
            <forwarded xmlns='urn:xmpp:forward:0'>\
            <message xmlns='jabber:client' from='a@b' to='c@d'>\
            <body>Hi</body>\
            <stanza-id xmlns='urn:xmpp:sid:0' by='c@d' id='28482-98726-73623'/>\
            </message>\
            </forwarded></result></message>";

        let msg = MamResultMessage::from_xml(xml).unwrap();
        let stanza_id = msg.result.forwarded.message.as_ref().unwrap()
            .stanza_id.as_ref().unwrap();
        assert_eq!(stanza_id.by.as_deref(), Some("c@d"));
        assert_eq!(stanza_id.id.as_deref(), Some("28482-98726-73623"));
    }

    #[test]
    fn non_mam_message_fails_to_parse_as_result()
    {
        // No <result/> child: this stanza is a normal message, not a MAM
        // result, and parsing must fail so normal dispatch can continue.
        let xml = "<message type='chat' from='a@b'><body>hi</body></message>";
        assert!(MamResultMessage::from_xml(xml).is_err());
    }

    #[test]
    fn parse_fin_result()
    {
        // Example 4: the complete flag is omitted (i.e. false).
        let xml = "<iq type='result' id='juliet1'>\
            <fin xmlns='urn:xmpp:mam:2'>\
            <set xmlns='http://jabber.org/protocol/rsm'>\
            <first index='0'>28482-98726-73623</first>\
            <last>09af3-cc343-b409f</last>\
            </set></fin></iq>";

        let result = MamFinResult::from_xml(xml).unwrap();
        assert_eq!(result.iq_type, "result");
        let fin = result.fin.unwrap();
        assert!(!fin.complete);
        assert_eq!(fin.stable, None);

        let set = fin.set.unwrap();
        assert_eq!(set.first.unwrap().id.as_deref(), Some("28482-98726-73623"));
        assert_eq!(set.last.as_deref(), Some("09af3-cc343-b409f"));
        assert_eq!(set.count, None);
    }

    #[test]
    fn parse_fin_result_complete_with_count()
    {
        // Example 22: last page, complete, with a count, but unstable.
        let xml = "<iq type='result' id='u29303'>\
            <fin xmlns='urn:xmpp:mam:2' complete='true' stable='false'>\
            <set xmlns='http://jabber.org/protocol/rsm'>\
            <first index='0'>23452-4534-1</first>\
            <last>390-2342-22</last>\
            <count>16</count>\
            </set></fin></iq>";

        let fin = MamFinResult::from_xml(xml).unwrap().fin.unwrap();
        assert!(fin.complete);
        assert_eq!(fin.stable, Some(false));

        let set = fin.set.unwrap();
        let first = set.first.unwrap();
        assert_eq!(first.id.as_deref(), Some("23452-4534-1"));
        assert_eq!(first.index, Some(0));
        assert_eq!(set.count, Some(16));
    }

    #[test]
    fn parse_error_reply_has_no_fin()
    {
        // Example 21: an unknown UID in <after/> yields an item-not-found
        // error instead of a <fin/>.
        let xml = "<iq type='error' id='q29303'>\
            <error type='cancel'>\
            <item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>\
            </error></iq>";

        let result = MamFinResult::from_xml(xml).unwrap();
        assert_eq!(result.iq_type, "error");
        assert!(result.fin.is_none());
    }

    #[test]
    fn parse_supported_fields()
    {
        // Example 15 (subset, plus the open-validated ids field).
        let xml = "<iq type='result' id='form1'>\
            <query xmlns='urn:xmpp:mam:2'>\
            <x xmlns='jabber:x:data' type='form'>\
            <field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>\
            <field type='jid-single' var='with'/>\
            <field type='text-single' var='start'/>\
            <field type='text-single' var='end'/>\
            <field type='list-multi' var='ids'>\
            <validate xmlns='http://jabber.org/protocol/xdata-validate' datatype='xs:string'>\
            <open/>\
            </validate>\
            </field>\
            </x></query></iq>";

        let result = MamFieldsResult::from_xml(xml).unwrap();
        assert_eq!(result.iq_type, "result");

        let form = result.query.unwrap().x.unwrap();
        assert_eq!(form.form_type.as_deref(), Some("form"));
        let vars: Vec<&str> = form.fields.iter().map(|f| f.var.as_str()).collect();
        assert_eq!(vars, vec!["FORM_TYPE", "with", "start", "end", "ids"]);

        let with = &form.fields[1];
        assert_eq!(with.field_type.as_deref(), Some("jid-single"));
        assert!(with.values.is_empty());

        let form_type = &form.fields[0];
        assert_eq!(form_type.values, vec![MAM_NS]);
    }

    #[test]
    fn parse_metadata_result()
    {
        // Example 26.
        let xml = "<iq type='result' id='jui8921rr9'>\
            <metadata xmlns='urn:xmpp:mam:2'>\
            <start id='YWxwaGEg' timestamp='2008-08-22T21:09:04Z'/>\
            <end id='b21lZ2Eg' timestamp='2020-04-20T14:34:21Z'/>\
            </metadata></iq>";

        let result = MamMetadataResult::from_xml(xml).unwrap();
        assert_eq!(result.iq_type, "result");

        let metadata = result.metadata.unwrap();
        let start = metadata.start.unwrap();
        assert_eq!(start.id.as_deref(), Some("YWxwaGEg"));
        assert_eq!(start.timestamp.as_deref(), Some("2008-08-22T21:09:04Z"));
        let end = metadata.end.unwrap();
        assert_eq!(end.id.as_deref(), Some("b21lZ2Eg"));
        assert_eq!(end.timestamp.as_deref(), Some("2020-04-20T14:34:21Z"));
    }

    #[test]
    fn parse_metadata_empty_archive()
    {
        // An empty archive produces an empty <metadata/>.
        let xml = "<iq type='result' id='m1'><metadata xmlns='urn:xmpp:mam:2'/></iq>";
        let result = MamMetadataResult::from_xml(xml).unwrap();
        let metadata = result.metadata.unwrap();
        assert!(metadata.start.is_none());
        assert!(metadata.end.is_none());
    }
}
