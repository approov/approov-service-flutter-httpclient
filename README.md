# Approov Service for Flutter HttpClient

![Flutter](https://img.shields.io/badge/Flutter-3.7%2B-02569B?logo=flutter&logoColor=white)
![pub.dev](https://img.shields.io/pub/v/approov_service_flutter_httpclient.svg?label=pub.dev&logo=dart&logoColor=white)
![iOS](https://img.shields.io/badge/iOS-12%2B-000000?logo=apple&logoColor=white)
![Android](https://img.shields.io/badge/Android-minSdk%2023-3DDC84?logo=android&logoColor=white)
![Approov SDK](https://img.shields.io/badge/Approov%20SDK-3.7.0-0A66C2)
![Message Signing](https://img.shields.io/badge/Message%20Signing-RFC%209421-1f6feb)

This package adds [Approov](https://www.approov.io) to a Flutter app that uses the `dart:io` `HttpClient`, or the [`package:http`](https://pub.dev/packages/http) `Client`. After you initialize it, the package adds an Approov token to each request that your app sends to your API domains through an `ApproovHttpClient` or an `ApproovClient`. The token, a signed JWT, provides proof of attestation. Your backend checks it to decide whether to accept or reject the request.

The package also pins the TLS connection to each of your API domains. See [connection validation](ADVANCED.md#connection-validation).

## BEFORE YOU START

You need:

* an Approov account, trial or paid, and its account ID
* your API domains [added to Approov](https://docs.approov.io/getting-started/add-api-domains/). The package adds a token only to requests to these domains.

The [Quickstart](https://github.com/approov/quickstart-flutter-httpclient) shows a full integration. Optional features are in [ADVANCED.md](ADVANCED.md). Every method is in [REFERENCE.md](REFERENCE.md).

## ADDING THE DEPENDENCY

Add the package to your `pubspec.yaml`:

```yaml
dependencies:
  approov_service_flutter_httpclient: ^3.7.0
```

Then run:

```bash
flutter pub get
```

The package brings in the Approov SDK 3.7.0 for [Android](https://github.com/approov/approov-android-sdk) and [iOS](https://github.com/approov/approov-ios-sdk).

### Android

The Approov SDK is in the Approov Maven repository, `https://maven.approov.io`, not on Maven Central. The package adds this repository to the Gradle build of your app. If your `settings.gradle` file sets `repositoriesMode`, add the repository there yourself.

The package supports Android 6.0 (API level 23) and later. Set `minSdk` to 23 or more in `android/app/build.gradle`. The package adds the `INTERNET` and `ACCESS_NETWORK_STATE` permissions to your app manifest.

If the manifest merge reports a conflict on `application@label`, add `tools:replace="android:label"` to the `<application>` element in `android/app/src/main/AndroidManifest.xml`. The `tools` prefix needs `xmlns:tools="http://schemas.android.com/tools"` on the `<manifest>` element.

### iOS

The package supports iOS 12.0 and later. It works with Swift Package Manager, the default from Flutter 3.44, and with CocoaPods.

With Swift Package Manager, you need to do nothing more.

With CocoaPods, the Approov SDK pod comes from GitHub, not from the CocoaPods trunk. Add it to the `Runner` target in `ios/Podfile`, and run `pod install`:

```ruby
target 'Runner' do
  use_frameworks!
  pod 'approov-ios-sdk', :git => 'https://github.com/approov/approov-ios-sdk.git', :tag => '3.7.0'

  flutter_install_all_ios_pods File.dirname(File.realpath(__FILE__))
end
```

Xcode 27 builds only for iOS 15 or later. Set the deployment target of your app to iOS 15.0 or later. With CocoaPods, also set it for the pods. Your `Podfile` already has a `post_install` block. Add the deployment target setting into that block, after `flutter_additional_ios_build_settings(target)`, and run `pod install` again:

```ruby
post_install do |installer|
  installer.pods_project.targets.each do |target|
    flutter_additional_ios_build_settings(target)
    target.build_configurations.each do |config|
      if config.build_settings['IPHONEOS_DEPLOYMENT_TARGET'].to_f < 15.0
        config.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = '15.0'
      end
    end
  end
end
```

Do not add a second `post_install` block.

## INITIALIZING

Initialize `ApproovService` once, when your app starts, with your Approov account ID. Your account ID is in your onboarding email. The Approov CLI also shows it with `approov sdk -getConfigString`.

```dart
import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter/material.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    await ApproovService.initialize("<your-approov-account-id>");
  } on ApproovException catch (e) {
    // the account ID was not accepted, so start without Approov protection (bypass mode)
    debugPrint("Approov initialize failed: $e");
    await ApproovService.initialize("");
  }
  // then configure, after initialize (which resets the configuration), for example:
  // ApproovService.setTokenHeader("Authorization", "Bearer ");
  runApp(const MyApp());
}
```

About this example:

* `initialize` throws `ApproovException` if the SDK does not accept the account ID. The `catch` block then starts the package in **bypass mode**, with `""`. In bypass mode the package sends requests without Approov protection. See [bypass initialization](ADVANCED.md#bypass-initialization).
* Each `initialize` that succeeds resets the configuration to its defaults. Make your configuration calls after it. See [initialize, then configure](ADVANCED.md#initialize-then-configure).
* A request sent before `initialize` goes out without Approov protection. A request sent while `initialize` runs waits for it.

## MAKING REQUESTS

Use `ApproovHttpClient` in place of the `dart:io` `HttpClient`:

```dart
final client = ApproovHttpClient();
final request = await client.getUrl(Uri.parse("https://api.example.com/v1/items"));
final response = await request.close();
```

Or use `ApproovClient` in place of a `package:http` `Client`:

```dart
final client = ApproovClient();
final response = await client.get(Uri.parse("https://api.example.com/v1/items"));
```

When the package fails a request, your app receives an `ApproovException`, or one of its subclasses `ApproovNetworkException` and `ApproovRejectionException`.

## WHAT A REQUEST CARRIES

A request to one of your API domains carries the Approov token in the `Approov-Token` header. It also carries the `Approov-TraceID` debug header when the SDK gives a trace ID. Your backend checks the token. The package also substitutes your [secure strings](ADVANCED.md#secure-strings) and pins the connection.

By default, a request fails in the app if the device has a network problem. It goes ahead with an empty token header if the app cannot reach the Approov service. A request to a host that you did not add to Approov goes out unchanged. [What each request carries](ADVANCED.md#what-each-request-carries) and [what happens by default](ADVANCED.md#what-happens-by-default) have the details. A [service mutator](ADVANCED.md#service-mutators) changes these decisions. For example, `ApproovServiceMutator.ALWAYS_PROCEED` never fails a request because of its token fetch.

## MESSAGE SIGNING

Message signing adds HTTP message signatures (RFC 9421) to each request that carries a valid Approov token. It is off unless you install it. To add the install and the account signature, install the signer after `initialize`:

```dart
ApproovService.setServiceMutator(ApproovDefaultMessageSigning.combined());
```

Your backend can check the install signature only if the Approov token carries the install public key. Turn that on for your account with `approov policy -setInstallPubKey on` (see [installation message signing](https://docs.approov.io/operations/message-signing/installation/)).

See [message signing](ADVANCED.md#message-signing).

## CHECKING IT WORKS

Set `ApproovService.setLoggingLevel(ApproovLogLevel.DEBUG)` in a debug build. The log then shows the result of each token fetch. Before you add API domains, the result is `UNKNOWN_URL`. Your [metrics](https://docs.approov.io/operations/metrics-graphs/grafana-overview/) show the attestations of your app within a minute. See [diagnostics](ADVANCED.md#diagnostics).

## NEXT STEPS

1. [Register your app's signing certificate](https://docs.approov.io/getting-started/add-app-signing-certificates/), so that your release builds pass attestation.
2. [Check tokens on your backend](https://docs.approov.io/getting-started/integrate-backend/), and signatures if you installed message signing. This is the step that protects your API.
3. [Go live](https://docs.approov.io/getting-started/go-live/). Monitor first, then let your backend reject requests without a valid token.

## UPGRADING FROM 3.5.x

Read the [changelog](CHANGELOG.md) for the full list of changes. Test your app and backend together.

### Code changes

* 3.7.0 removes `setProceedOnNetworkFail`. To go ahead on network failures, install `ApproovServiceMutator.ALWAYS_PROCEED` or call `setUseApproovStatusIfNoToken(true)`.
* 3.7.0 removes `prefetch()`. The SDK does the prefetch itself.
* 3.7.0 removes `setApproovInterceptorExtensions` and `getApproovInterceptorExtensions`. Use `setServiceMutator` and `getServiceMutator`.
* 3.7.0 removes `ApproovTokenFetchResult.proceedOnNetworkFail`.
* A switch over `ApproovLogLevel` must handle the new values `INFO` and `DEBUG`.
* An `ApproovException` that your own mutator hook throws while the package processes a request reaches your app as an `ApproovException` that names the hook. Your exception is in its `error`.

### Behaviour changes from 3.5.8

* `NO_APPROOV_SERVICE` sends the token header with an empty token after any prefix, and the trace header when the SDK gives a trace ID. 3.5.8 left out the token header.
* `setUseApproovStatusIfNoToken(true)` puts the status name in the token header. Under `CLOSE_FAILURE` it also lets `NO_NETWORK`, `POOR_NETWORK` and `MITM_DETECTED` go ahead. In 3.5.8 these failed the request.
* A failed secure string fetch no longer fails the request. The status name replaces the key, such as `X-Api-Key: REJECTED`. A backend that checks the value must expect it.
* A request sent before `initialize` goes out without Approov protection. 3.5.8 threw an exception.
* With CocoaPods, add the `approov-ios-sdk` line to your `Podfile`. See [iOS](#ios).
