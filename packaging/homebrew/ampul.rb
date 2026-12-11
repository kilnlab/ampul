class Ampul < Formula
  desc "Hardware-isolated MicroVM sandboxes stored in a single portable SQLite file"
  homepage "https://github.com/kilnlab/ampul"
  version "0.4.0"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-apple-darwin.tar.gz"
      sha256 "d4a325b27482e2601d75a18ef65e54a8d4565365cd969fea9156b2bbaaf17941"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "412ba07741e24f7a49b6a54c4781dd1efe4d3ff4a9c00f4351d0587f9e5da9f2"
    end
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "286e57476cabe485f919ba58f277bc4aa88a2cab989207f04c971d8eb5fb1cec"
    end
  end

  depends_on "slp/krun/libkrun" if OS.mac?

  def install
    bin.install "ampul"
    if OS.mac? && File.exist?("entitlements.plist")
      system "/usr/bin/codesign", "--entitlements", "entitlements.plist",
             "--force", "-s", "-", bin/"ampul"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ampul --version")
  end
end
