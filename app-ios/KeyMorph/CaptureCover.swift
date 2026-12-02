import SwiftUI
import UIKit

/// There is no FLAG_SECURE on iOS. A screenshot still lands in the camera
/// roll. The cover blanks the switcher and hides text while the screen is
/// captured. It does not delete the shot.
final class CaptureCover: ObservableObject {
    @Published var hideText = false
    private var tokens: [NSObjectProtocol] = []

    func start() {
        let center = NotificationCenter.default
        tokens.append(center.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.hideText = true
        })
        tokens.append(center.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.hideText = UIScreen.main.isCaptured
        })
        tokens.append(center.addObserver(
            forName: UIScene.willDeactivateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.sceneWillResignActive()
        })
        tokens.append(center.addObserver(
            forName: UIScene.didActivateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.hideText = UIScreen.main.isCaptured
        })
    }

    func sceneWillResignActive() {
        hideText = true
    }

    var isCaptured: Bool { UIScreen.main.isCaptured }
}
