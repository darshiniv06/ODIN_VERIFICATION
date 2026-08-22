import xml.etree.ElementTree as ET
from app.ingestion.burp_parser import BurpParser

USER_TEXT = """This XML file does not appear to have any style information associated with it. The document tree is shown below.
<issues burpVersion="2024.10.6" exportTime="Mon Aug 17 17:50:40 UTC 2026">
<issue>
<serialNumber>8172940153762018834</serialNumber>
<type>2097408</type>
<name>Cross-site scripting (reflected)</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path>
<![CDATA[ /rest/products/search ]]>
</path>
<location>
<![CDATA[ /rest/products/search [q parameter] ]]>
</location>
<severity>High</severity>
<confidence>Firm</confidence>
<issueBackground>
<![CDATA[ Reflected cross-site scripting vulnerabilities arise when data is copied from a request and echoed into the application's immediate response in an unsafe way. ]]>
</issueBackground>
<remediationBackground>
<![CDATA[ The most effective way to avoid reflected cross-site scripting vulnerabilities is to encode all user-controllable data output by the application. ]]>
</remediationBackground>
<issueDetail>
<![CDATA[ The value of the <b>q</b> request parameter is copied into the application's response without being encoded or validated. ]]>
</issueDetail>
<requestresponse>
<request method="GET" base64="true">
<![CDATA[ R0VUIC9yZXN0L3Byb2R1Y3RzL3NlYXJjaD9xPSUzQ3NjcmlwdCUzRWFsZXJ0KDEpJTNDJTJGc2NyaXB0JTNFIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uLCB0ZXh0L3BsYWluLCAqLyoNCkFjY2VwdC1MYW5ndWFnZTogZW4tVVMsZW47cT0wLjkNClVzZXItQWdlbnQ6IE1vemlsbGEvNS4wIChXaW5kb3dzIE5UIDEwLjA7IFdpbjY0OyB4NjQpIEFwcGxlV2ViS2l0LzUzNy4zNiAoS0hUTUwsIGxpa2UgR2Vja28pIENocm9tZS8xMjguMC4wLjAgU2FmYXJpLzUzNy4zNg0KUmVmZXJlcjogaHR0cDovL2xvY2FsaG9zdDozMDAwLyMvc2VhcmNoP3E9JTNDc2NyaXB0JTNFYWxlcnQoMSklM0MlMkZzY3JpcHQlM0UNCkNvbm5lY3Rpb246IGNsb3NlDQoNCg== ]]>
</request>
<response base64="true">
<![CDATA[ SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb247IGNoYXJzZXQ9dXRmLTgNCkNvbnRlbnQtTGVuZ3RoOiAxODcNCkNvbm5lY3Rpb246IGNsb3NlDQoNCnsic3RhdHVzIjoic3VjY2VzcyIsImRhdGEiOltdLCJlcnJvciI6bnVsbCwicXVlcnkiOiI8c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+IiwibWVzc2FnZSI6Ik5vIHByb2R1Y3RzIG1hdGNoZWQgdGhlIHF1ZXJ5IDxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD4ifQ== ]]>
</response>
<responseRedirected>false</responseRedirected>
</requestresponse>
</issue>
</issues>"""

def test_fixed_parsing():
    content = USER_TEXT.strip()
    first_bracket = content.find("<")
    if first_bracket > 0:
        content = content[first_bracket:]

    parser = BurpParser()
    findings = parser._parse_xml(content)
    print(f"Fixed Parsing SUCCESS! Parsed {len(findings)} findings.")
    print("Title:", findings[0]["title"])
    print("Parameter:", findings[0]["parameter"])
    print("URL:", findings[0]["url"])

if __name__ == "__main__":
    test_fixed_parsing()
