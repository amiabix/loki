import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:loki_signer/design.dart';
import 'package:loki_signer/vortex.dart';
import 'package:material_ui/material_ui.dart';

// Scratch: renders brand stills (vortex backgrounds, wordmark) for the brand kit.
Future<void> _fonts() async {
  final loader = FontLoader('IBM Plex Sans');
  for (final w in ['Regular', 'Medium', 'SemiBold', 'Bold']) {
    loader.addFont(File('fonts/IBMPlexSans-$w.ttf').readAsBytes().then(ByteData.sublistView));
  }
  await loader.load();
}

void main() {
  setUpAll(_fonts);

  Future<void> shot(WidgetTester t, String name, Size logical, Widget child) async {
    t.view.physicalSize = logical * 2;
    t.view.devicePixelRatio = 2;
    addTearDown(t.view.reset);
    await t.pumpWidget(Directionality(textDirection: TextDirection.ltr, child: RepaintBoundary(child: child)));
    await t.pump(const Duration(milliseconds: 100));
    await expectLater(find.byType(RepaintBoundary).first, matchesGoldenFile('brand/$name.png'));
  }

  for (final dark in [true, false]) {
    final c = LokiColors(dark);
    final mode = dark ? 'dark' : 'light';
    testWidgets('vortex 16x9 $mode', (t) => shot(t, 'vortex-16x9-$mode', const Size(1920, 1080),
        ColoredBox(color: c.bg, child: Vortex(dark: dark, still: true))));
    testWidgets('vortex 9x16 $mode', (t) => shot(t, 'vortex-9x16-$mode', const Size(1080, 1920),
        ColoredBox(color: c.bg, child: Vortex(dark: dark, still: true))));
    testWidgets('wordmark $mode', (t) => shot(t, 'wordmark-$mode', const Size(1200, 400),
        ColoredBox(color: c.bg, child: Center(child: Text('LOKI', style: lokiSans(168, weight: 800, spacing: 30, color: c.ink))))));
    testWidgets('wordmark transparent $mode', (t) => shot(t, 'wordmark-transparent-on-$mode', const Size(1200, 400),
        Center(child: Text('LOKI', style: lokiSans(168, weight: 800, spacing: 30, color: c.ink)))));
  }
}
