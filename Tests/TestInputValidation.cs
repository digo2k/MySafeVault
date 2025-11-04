using NUnit.Framework;
using MySafeVault.Utils;

[TestFixture]
public class TestInputValidation
{
    [Test]
    public void TestForSQLInjection()
    {
        // Typical SQL injection payloads should be rejected by our simple validation
        var malicious1 = "Robert'); DROP TABLE Students;--";
        var malicious2 = "1 OR 1=1; --";

        Assert.IsFalse(ValidationHelpers.IsValidUserInput(malicious1), "SQL injection pattern should be invalid");
        Assert.IsFalse(ValidationHelpers.IsValidUserInput(malicious2), "SQL injection pattern should be invalid");

        // A safe username should pass
        var safe = "Alice123@#";
        Assert.IsTrue(ValidationHelpers.IsValidUserInput(safe), "Allowed characters should be valid");
    }

    [Test]
    public void TestForXSS()
    {
        // XSS payloads including angle brackets should be rejected
        var xss1 = "<script>alert('x')</script>";
        var xss2 = "<img src=x onerror=alert(1) />";

        Assert.IsFalse(ValidationHelpers.IsValidUserInput(xss1), "XSS pattern should be invalid");
        Assert.IsFalse(ValidationHelpers.IsValidUserInput(xss2), "XSS pattern should be invalid");

        // Another safe sample
        var safe = "bob_smith$"; // note: underscore is not allowed by current validator and would be rejected
        Assert.IsFalse(ValidationHelpers.IsValidUserInput(safe), "Underscore is not allowed by current rules and should be invalid");
    }
}
