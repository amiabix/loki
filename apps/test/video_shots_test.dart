import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:loki_signer/main.dart';
import 'package:loki_signer/wallet_api.dart';
import 'package:material_ui/material_ui.dart';

import 'fixture_wallet.dart';

const _vault = '7d193b42e1f04c8a9b2d6e5f3a7c1b0d9e8f7a6b5c4d3e2f1a0b9c8d7ea3cd98';
const _recipient = FixtureWallet.recipient;
const _txid = 'a1775f8c11a4b2ec0fb592973fac1bb776b46eb0d51a4dbd33bda439a6c566d8';

class ShotWallet implements WalletApi {
  ShotWallet({this.running = true, this.fresh = false});
  bool running;
  final bool fresh;
  String vaultPhase = 'active'; // active | roster
  String payPhase = 'signing'; // signing | confirmed

  Json get payment => {
    'attempt': 'a' * 64,
    'direction': 'sent',
    'amount_zat': '100000',
    'fee_zat': '10000',
    'recipient': _recipient,
    'proposer': 2,
    'created_at': 1797345120,
    'phase': payPhase,
    if (payPhase == 'signing') ...{
      'approvals': [2],
      'signers': [1, 2],
      'can_discard': false,
    },
    if (payPhase == 'confirmed') ...{'txid': _txid, 'mined_height': 4744948},
  };

  @override
  Future<Json> profile() async => {
    'profile': fresh && !running ? 'fresh' : 'vault',
    'running': running,
    'slot': 1,
  };

  @override
  Future<Json> request(String path, [Json? body]) async {
    if (!running) throw StateError('locked');
    final uri = Uri.parse(path);
    return switch (uri.path) {
      'status' when uri.hasQuery => {
        'phase': 'compare_roster',
        'fingerprint': 'd' * 64,
        'roster_code': '5824 7906 1348 0527 6193 8072',
        'confirmations': 1,
        'confirmed': false,
      },
      'status' => {
        'phase': 'home',
        'network': 'testnet',
        'profile': {'id': 'a' * 64, 'name': 'Ayush', 'version': 1},
        'paired_coordinator': 'https://loki.megabyt.sh',
        'connect_code': 'eyJ2IjoxfQ',
        'vaults': [
          {
            'vault': _vault,
            'name': 'Treasury',
            'active': vaultPhase == 'active',
            'threshold': 2,
            'members': 3,
            'my_slot': 1,
          },
        ],
      },
      'pending' => {
        'pending': [if (payPhase == 'signing') payment],
      },
      'balance' => {
        'balance_zat': payPhase == 'confirmed' ? 22380000 : 22490000,
        'spendable_zat': 22490000,
        'max_payment_zat': 22480000,
        'scanned_height': 4744949,
      },
      'payments' => {
        'payments': [
          payment,
          {
            'attempt': 'c' * 64,
            'direction': 'received',
            'amount_zat': '25000000',
            'txid': '3f9b2c71d04ae6585b1c9e2d7a40f86c13e5b9d2a7046fc8e1b35d9a2c7f6e04',
            'phase': 'confirmed',
            'mined_height': 3709112,
          },
        ],
      },
      'payment-draft' => {
        'attempt': 'd' * 64,
        'fee_zat': '10000',
        'change_zat': '22380000',
      },
      'payment-status' => {
        'phase': 'signing',
        'approvals': [2],
        'intent': {
          'proposer': 2,
          'signers': [1, 2],
        },
      },
      'recovery-status' => {'recovery_backup': true},
      _ => <String, dynamic>{},
    };
  }

  @override
  Future<void> unlock() async => running = true;
  @override
  Future<void> pair(String link) async => running = true;
  @override
  Future<String?> pendingInvite() async => null;
  @override
  Future<void> restore() async {}
  @override
  Future<void> lock() async => running = false;
  @override
  Future<List<Json>> addresses() async => [
    {'name': 'Treasury', 'slot': 1, 'address': _recipient},
  ];
  @override
  Future<void> exportBackup(String vault) async {}
  @override
  Future<void> explorer(String txid) async {}
  @override
  Future<void> appearance(String mode) async {}
}

Future<void> _loadFonts() async {
  Future<void> load(String family, List<String> files) async {
    final loader = FontLoader(family);
    for (final f in files) {
      loader.addFont(
        File(f).readAsBytes().then((b) => ByteData.sublistView(b)),
      );
    }
    await loader.load();
  }

  await load('IBM Plex Sans', [
    for (final w in ['Regular', 'Medium', 'SemiBold', 'Bold'])
      'fonts/IBMPlexSans-$w.ttf',
  ]);
  await load('IBM Plex Mono', [
    for (final w in ['Regular', 'Medium', 'SemiBold'])
      'fonts/IBMPlexMono-$w.ttf',
  ]);
  final icons =
      '${Platform.environment['FLUTTER_ROOT']}/bin/cache/artifacts/material_fonts/MaterialIcons-Regular.otf';
  await load('MaterialIcons', [icons]);
}

void main() {
  setUpAll(_loadFonts);

  for (final dark in [false, true]) {
    final suffix = dark ? 'dark' : 'light';

    Future<void> start(WidgetTester tester, WalletApi api) async {
      tester.view.physicalSize = const Size(2880, 1800);
      tester.view.devicePixelRatio = 2;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        LokiApp(api: api, initialTheme: dark ? ThemeMode.dark : ThemeMode.light),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
    }

    Future<void> tap(WidgetTester tester, Finder finder) async {
      await tester.ensureVisible(finder);
      await tester.tap(finder);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
    }

    Future<void> shot(WidgetTester tester, String name) async {
      await tester.pump(const Duration(milliseconds: 600));
      await expectLater(
        find.byType(MaterialApp),
        matchesGoldenFile('shots/$name-$suffix.png'),
      );
    }

    testWidgets('connect $suffix', (tester) async {
      await start(tester, ShotWallet(running: false, fresh: true));
      await tap(tester, find.text('Connect'));
      await tester.enterText(find.byType(TextFormField), 'loki.megabyt.sh');
      await tester.pump();
      await shot(tester, '01-connect');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('setup vault $suffix', (tester) async {
      await start(tester, ShotWallet());
      await tap(tester, find.text('Create vault'));
      await tester.enterText(find.byType(TextField), 'Treasury');
      await tester.pump();
      await shot(tester, '02-setup-vault');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('roster $suffix', (tester) async {
      await start(tester, ShotWallet()..vaultPhase = 'roster');
      await tap(tester, find.text('Treasury').first);
      await shot(tester, '03-roster');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('vault home $suffix', (tester) async {
      await start(tester, ShotWallet());
      await tap(tester, find.text('Treasury').first);
      await shot(tester, '04-vault-home');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('propose $suffix', (tester) async {
      await start(tester, ShotWallet());
      await tap(tester, find.text('Treasury').first);
      await tap(tester, find.text('Send').last);
      final fields = find.byType(TextField);
      await tester.enterText(fields.at(0), _recipient);
      await tester.enterText(fields.at(1), '0.001');
      await tester.pump();
      await shot(tester, '05-propose');
      await tap(tester, find.text('Prepare draft'));
      await shot(tester, '05b-propose-draft');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('payment pending $suffix', (tester) async {
      await start(tester, ShotWallet());
      await tap(tester, find.text('History').first);
      await tap(tester, find.text('Payment proposal').first);
      await shot(tester, '06-payment-pending');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('payment sent $suffix', (tester) async {
      await start(tester, ShotWallet()..payPhase = 'confirmed');
      await tap(tester, find.text('History').first);
      await tap(tester, find.text('Sent').first);
      await shot(tester, '07-payment-sent');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('welcome back $suffix', (tester) async {
      await start(tester, ShotWallet(running: false));
      await shot(tester, '08-welcome-back');
      await tester.pumpWidget(const SizedBox());
    });
  }
}
