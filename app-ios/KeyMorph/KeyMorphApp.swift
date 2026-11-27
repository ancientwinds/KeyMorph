import SwiftUI

@main
struct KeyMorphApp: App {
    @StateObject private var cover = CaptureCover()

    var body: some Scene {
        WindowGroup {
            ConversationView(cover: cover, bodyText: "")
                .onAppear { cover.start() }
        }
    }
}
