import SwiftUI
import UIKit

/// Message text sits in a secure field. Selection and the pasteboard are off.
/// The cipher on the wire is still the pad.
struct SecureBody: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextField {
        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        field.text = text
        return field
    }

    func updateUIView(_ field: UITextField, context: Context) {
        field.isSecureTextEntry = true
        field.text = text
    }
}

struct ConversationView: View {
    @ObservedObject var cover: CaptureCover
    let bodyText: String

    var body: some View {
        ZStack {
            SecureBody(text: cover.hideText ? "" : bodyText)
                .textSelection(.disabled)
            if cover.hideText {
                Color.black.ignoresSafeArea()
            }
        }
    }
}

enum ShareGate {
    static func refusesPasteboard(_ bytes: [UInt8]) -> Bool {
        let _ = bytes
        return true
    }
}
