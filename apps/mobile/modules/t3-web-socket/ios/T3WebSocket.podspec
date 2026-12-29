Pod::Spec.new do |s|
  s.name = 'T3WebSocket'
  s.version = '1.0.0'
  s.summary = 'Native WebSocket and direct transport services for T3 Code mobile.'
  s.description = 'Provides the existing URLSession WebSocket client with permessage-deflate plus route-aware Bonjour, TLS-pinned HTTP, and WebSocket connections.'
  s.author = 'T3 Tools'
  s.homepage = 'https://t3tools.com'
  s.platform = :ios, '18.0'
  s.source = { :path => '.' }
  s.static_framework = true
  s.dependency 'ExpoModulesCore'
  s.frameworks = 'Network', 'Security'
  s.source_files = '*.swift'
end
