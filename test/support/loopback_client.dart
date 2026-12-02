// A client for tests that send an https URL to a local server. Every connection goes to the server
// over a plain socket, whatever the URL, so a test needs no certificate. ApproovClient is
// IOClient(ApproovHttpClient()), so this client takes the same path through the service layer.
import 'dart:io';

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart' as httpio;

/// Returns a client whose connections all go to [server].
http.Client loopbackClient(HttpServer server) {
  final client = ApproovHttpClient();
  client.connectionFactory = (uri, proxyHost, proxyPort) =>
      Socket.startConnect(server.address, server.port);
  return httpio.IOClient(client);
}
