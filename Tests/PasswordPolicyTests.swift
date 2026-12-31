import XCTest

final class PasswordPolicyTests: XCTestCase {
    func testNewPasswordsPreserveBytesAndAcceptLongPhrases() {
        let phrase = "  " + String(repeating: "long and random test fixture ", count: 4) + "  "
        XCTAssertNil(PasswordPolicy.problem(phrase, confirmation: phrase))
        XCTAssertNotNil(PasswordPolicy.problem(phrase, confirmation: phrase.trimmingCharacters(in: .whitespaces)))
        XCTAssertNotNil(PasswordPolicy.problem("too short", confirmation: "too short"))
        let common = "correct horse battery staple"
        XCTAssertNotNil(PasswordPolicy.problem(common, confirmation: common))
        let padded = "       password       "
        XCTAssertNotNil(PasswordPolicy.problem(padded, confirmation: padded))
        XCTAssertEqual(EFFWordList.words.count, 7776)
        XCTAssertEqual(Set(EFFWordList.words).count, 7776)
        XCTAssertEqual(GeneratorViewModel().wordCount, 6)
    }
}
