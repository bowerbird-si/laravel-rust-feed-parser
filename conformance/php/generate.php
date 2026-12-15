<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use SimplePie\Content\Type\Sniffer;
use SimplePie\HTTP\RawTextResponse;
use SimplePie\IRI;
use SimplePie\Misc;
use SimplePie\Parse\Date;
use SimplePie\Registry;
use SimplePie\Sanitize;
use SimplePie\SimplePie;

date_default_timezone_set('UTC');
error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_NOTICE & ~E_USER_DEPRECATED);

$repoRoot = dirname(__DIR__, 2);
$casesDir = $repoRoot . '/conformance/cases';
$fixturesDir = $repoRoot . '/conformance/fixtures';

if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0755, true);
}

function writeJson(string $path, array $data): void
{
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    file_put_contents($path, $json . "\n");
}

function provenance(): array
{
    return [
        'upstream' => 'simplepie/simplepie',
        'upstream_version' => SimplePie::VERSION,
        'php_version' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
        'generator' => 'conformance/php/generate.php',
    ];
}

function serializeAuthors(?array $authors): array
{
    if ($authors === null) {
        return [];
    }
    $out = [];
    foreach ($authors as $a) {
        $out[] = [
            'name' => $a->get_name(),
            'link' => $a->get_link(),
            'email' => $a->get_email(),
        ];
    }
    return $out;
}

function serializeCategories(?array $categories): array
{
    if ($categories === null) {
        return [];
    }
    $out = [];
    foreach ($categories as $c) {
        $out[] = [
            'term' => $c->get_term(),
            'scheme' => $c->get_scheme(),
            'label' => $c->get_label(),
            'label_strict' => $c->get_label(true),
            'type' => $c->get_type(),
        ];
    }
    return $out;
}

function serializeEnclosures(?array $enclosures): array
{
    if ($enclosures === null) {
        return [];
    }
    $out = [];
    foreach ($enclosures as $e) {
        $captions = [];
        foreach ((array) $e->get_captions() as $cap) {
            $captions[] = [
                'type' => $cap->get_type(),
                'language' => $cap->get_language(),
                'start_time' => $cap->get_starttime(),
                'end_time' => $cap->get_endtime(),
                'text' => $cap->get_text(),
            ];
        }
        $credits = [];
        foreach ((array) $e->get_credits() as $cr) {
            $credits[] = [
                'role' => $cr->get_role(),
                'scheme' => $cr->get_scheme(),
                'name' => $cr->get_name(),
            ];
        }
        $ratings = [];
        foreach ((array) $e->get_ratings() as $r) {
            $ratings[] = [
                'scheme' => $r->get_scheme(),
                'value' => $r->get_value(),
            ];
        }
        $restrictions = [];
        foreach ((array) $e->get_restrictions() as $res) {
            $restrictions[] = [
                'relationship' => $res->get_relationship(),
                'type' => $res->get_type(),
                'value' => $res->get_value(),
            ];
        }
        $copyright = $e->get_copyright();
        $out[] = [
            'link' => $e->get_link(),
            'type' => $e->get_type(),
            'real_type' => $e->get_real_type(),
            'length' => $e->get_length(),
            'size' => $e->get_size(),
            'extension' => $e->get_extension(),
            'handler' => $e->get_handler(),
            'bitrate' => $e->get_bitrate(),
            'channels' => $e->get_channels(),
            'duration' => $e->get_duration(),
            'duration_formatted' => $e->get_duration(true),
            'expression' => $e->get_expression(),
            'framerate' => $e->get_framerate(),
            'height' => $e->get_height(),
            'width' => $e->get_width(),
            'language' => $e->get_language(),
            'medium' => $e->get_medium(),
            'player' => $e->get_player(),
            'sampling_rate' => $e->get_sampling_rate(),
            'title' => $e->get_title(),
            'description' => $e->get_description(),
            'hashes' => $e->get_hashes() ?? [],
            'keywords' => $e->get_keywords() ?? [],
            'thumbnails' => $e->get_thumbnails() ?? [],
            'captions' => $captions,
            'categories' => serializeCategories($e->get_categories()),
            'copyright' => $copyright === null ? null : [
                'url' => $copyright->get_url(),
                'attribution' => $copyright->get_attribution(),
            ],
            'credits' => $credits,
            'ratings' => $ratings,
            'restrictions' => $restrictions,
        ];
    }
    return $out;
}

function serializeSource(?\SimplePie\Source $source): ?array
{
    if ($source === null) {
        return null;
    }
    return [
        'title' => $source->get_title(),
        'description' => $source->get_description(),
        'permalink' => $source->get_permalink(),
        'links_alternate' => array_values($source->get_links('alternate') ?? []),
        'authors' => serializeAuthors($source->get_authors()),
        'contributors' => serializeAuthors($source->get_contributors()),
        'categories' => serializeCategories($source->get_categories()),
        'copyright' => $source->get_copyright(),
        'language' => $source->get_language(),
        'latitude' => $source->get_latitude(),
        'longitude' => $source->get_longitude(),
        'image_url' => $source->get_image_url(),
    ];
}

function serializeItem(\SimplePie\Item $item): array
{
    $thumb = $item->get_thumbnail();
    return [
        'id' => $item->get_id(),
        'id_hash' => $item->get_id(true),
        'title' => $item->get_title(),
        'description' => $item->get_description(),
        'description_only' => $item->get_description(true),
        'content' => $item->get_content(),
        'content_only' => $item->get_content(true),
        'permalink' => $item->get_permalink(),
        'links_alternate' => array_values($item->get_links('alternate') ?? []),
        'links_enclosure' => array_values($item->get_links('enclosure') ?? []),
        'links_related' => array_values($item->get_links('related') ?? []),
        'date_timestamp' => $item->get_date('U'),
        'date_gmdate' => $item->get_gmdate('Y-m-d H:i:s'),
        'updated_timestamp' => $item->get_updated_date('U'),
        'updated_gmdate' => $item->get_updated_gmdate('Y-m-d H:i:s'),
        'authors' => serializeAuthors($item->get_authors()),
        'contributors' => serializeAuthors($item->get_contributors()),
        'categories' => serializeCategories($item->get_categories()),
        'copyright' => $item->get_copyright(),
        'latitude' => $item->get_latitude(),
        'longitude' => $item->get_longitude(),
        'thumbnail' => $thumb,
        'enclosures' => serializeEnclosures($item->get_enclosures()),
        'source' => serializeSource($item->get_source()),
    ];
}

function makeFeed(array $case, string $rawBytes): SimplePie
{
    $sp = new SimplePie();
    $sp->enable_cache(false);
    if (isset($case['order_by_date'])) {
        $sp->enable_order_by_date((bool) $case['order_by_date']);
    }
    if (isset($case['input_encoding']) && $case['input_encoding'] !== null) {
        $sp->set_input_encoding((string) $case['input_encoding']);
    }
    if (isset($case['https_domains'])) {
        $sp->set_https_domains($case['https_domains']);
    }
    if (isset($case['strip_comments'])) {
        $sp->strip_comments((bool) $case['strip_comments']);
    }
    $sp->set_raw_data($rawBytes);
    return $sp;
}

// 1. Feeds
$feedCases = json_decode(file_get_contents($casesDir . '/feeds.json'), true, 512, JSON_THROW_ON_ERROR);
$feedFixtures = [];
foreach ($feedCases['cases'] as $case) {
    if (($case['kind'] ?? 'single') === 'merge') {
        $feeds = [];
        foreach ($case['feeds'] as $xml) {
            $sp = new SimplePie();
            $sp->enable_cache(false);
            $sp->set_raw_data($xml);
            $sp->init();
            $feeds[] = $sp;
        }
        $merged = SimplePie::merge_items(
            $feeds,
            (int) ($case['start'] ?? 0),
            (int) ($case['end'] ?? 0),
            (int) ($case['limit'] ?? 0)
        );
        $feedFixtures[] = [
            'id' => $case['id'],
            'kind' => 'merge',
            'items' => array_map(static fn ($it) => serializeItem($it), $merged),
        ];
        continue;
    }

    $raw = isset($case['xml_base64']) ? base64_decode($case['xml_base64'], true) : (string) $case['xml'];
    $sp = makeFeed($case, $raw);
    $ok = $sp->init();
    $start = (int) ($case['start'] ?? 0);
    $end = (int) ($case['end'] ?? 0);
    $items = $ok ? $sp->get_items($start, $end) : [];

    $rawTagChecks = [];
    if (isset($case['raw_tags'])) {
        foreach ($case['raw_tags'] as $check) {
            $scope = $check['scope'];
            $ns = $check['namespace'];
            $tag = $check['tag'];
            $tags = match ($scope) {
                'feed' => $sp->get_feed_tags($ns, $tag),
                'channel' => $sp->get_channel_tags($ns, $tag),
                'image' => $sp->get_image_tags($ns, $tag),
                'item0' => isset($items[0]) ? $items[0]->get_item_tags($ns, $tag) : null,
                default => null,
            };
            $rawTagChecks[] = [
                'scope' => $scope,
                'namespace' => $ns,
                'tag' => $tag,
                'count' => $tags === null ? 0 : count($tags),
                'first_data' => $tags[0]['data'] ?? null,
            ];
        }
    }

    $feedFixtures[] = [
        'id' => $case['id'],
        'kind' => 'single',
        'ok' => $ok,
        'has_error' => $sp->error() !== null,
        'type' => $sp->get_type(),
        'title' => $ok ? $sp->get_title() : null,
        'description' => $ok ? $sp->get_description() : null,
        'permalink' => $ok ? $sp->get_permalink() : null,
        'links_alternate' => $ok ? array_values($sp->get_links('alternate') ?? []) : [],
        'links_self' => $ok ? array_values($sp->get_links('self') ?? []) : [],
        'links_iana_alternate' => $ok ? array_values($sp->get_links(SimplePie::IANA_LINK_RELATIONS_REGISTRY . 'alternate') ?? []) : [],
        'language' => $ok ? $sp->get_language() : null,
        'copyright' => $ok ? $sp->get_copyright() : null,
        'latitude' => $ok ? $sp->get_latitude() : null,
        'longitude' => $ok ? $sp->get_longitude() : null,
        'base' => $ok ? $sp->get_base() : '',
        'image' => $ok ? [
            'title' => $sp->get_image_title(),
            'url' => $sp->get_image_url(),
            'link' => $sp->get_image_link(),
            'width' => $sp->get_image_width(),
            'height' => $sp->get_image_height(),
        ] : null,
        'authors' => $ok ? serializeAuthors($sp->get_authors()) : [],
        'contributors' => $ok ? serializeAuthors($sp->get_contributors()) : [],
        'categories' => $ok ? serializeCategories($sp->get_categories()) : [],
        'item_quantity' => $ok ? $sp->get_item_quantity() : 0,
        'items' => array_map(static fn ($it) => serializeItem($it), $items),
        'raw_tags' => $rawTagChecks,
    ];
}
writeJson($fixturesDir . '/feeds.json', ['provenance' => provenance(), 'cases' => $feedFixtures]);

// 2. Encodings
$encCases = json_decode(file_get_contents($casesDir . '/encodings.json'), true, 512, JSON_THROW_ON_ERROR);
$encFixtures = [];
$registry = new Registry();
foreach ($encCases['cases'] as $case) {
    $raw = isset($case['xml_base64']) ? base64_decode($case['xml_base64'], true) : (string) $case['xml'];
    $detected = Misc::xml_encoding($raw, $registry);
    $sp = makeFeed($case, $raw);
    $ok = $sp->init();
    $item0 = $ok ? $sp->get_item(0) : null;
    $encFixtures[] = [
        'id' => $case['id'],
        'detected_encodings' => array_values($detected),
        'ok' => $ok,
        'title' => $ok ? $sp->get_title() : null,
        'item_title' => $item0?->get_title(),
        'item_description' => $item0?->get_description(),
    ];
}
writeJson($fixturesDir . '/encodings.json', ['provenance' => provenance(), 'cases' => $encFixtures]);

// 3. Dates
$dateCases = json_decode(file_get_contents($casesDir . '/dates.json'), true, 512, JSON_THROW_ON_ERROR);
$dateParser = Date::get();
$dateFixtures = [];
foreach ($dateCases['cases'] as $case) {
    $ts = $dateParser->parse((string) $case['input']);
    $dateFixtures[] = [
        'id' => $case['id'],
        'input' => $case['input'],
        'timestamp' => $ts === false ? null : $ts,
        'utc' => $ts === false ? null : gmdate('Y-m-d\TH:i:s\Z', $ts),
    ];
}
writeJson($fixturesDir . '/dates.json', ['provenance' => provenance(), 'cases' => $dateFixtures]);

// 4. Sanitize
$sanCases = json_decode(file_get_contents($casesDir . '/sanitize.json'), true, 512, JSON_THROW_ON_ERROR);
$sanFixtures = [];
foreach ($sanCases['cases'] as $case) {
    $san = new Sanitize();
    $san->set_registry(new Registry());
    $san->pass_cache_data(false);
    if (array_key_exists('strip_htmltags', $case)) {
        $san->strip_htmltags($case['strip_htmltags']);
    }
    if (isset($case['encode_instead_of_strip'])) {
        $san->encode_instead_of_strip((bool) $case['encode_instead_of_strip']);
    }
    if (array_key_exists('strip_attributes', $case)) {
        $san->strip_attributes($case['strip_attributes']);
    }
    if (isset($case['rename_attributes'])) {
        $san->rename_attributes($case['rename_attributes']);
    }
    if (isset($case['add_attributes'])) {
        $san->add_attributes($case['add_attributes']);
    }
    if (isset($case['strip_comments'])) {
        $san->strip_comments((bool) $case['strip_comments']);
    }
    if (isset($case['remove_div'])) {
        $san->remove_div((bool) $case['remove_div']);
    }
    if (isset($case['https_domains'])) {
        $san->set_https_domains($case['https_domains']);
    }
    $type = match ($case['construct']) {
        'text' => SimplePie::CONSTRUCT_TEXT,
        'html' => SimplePie::CONSTRUCT_HTML,
        'xhtml' => SimplePie::CONSTRUCT_XHTML,
        'base64_html' => SimplePie::CONSTRUCT_BASE64 | SimplePie::CONSTRUCT_HTML,
        'base64_text' => SimplePie::CONSTRUCT_BASE64 | SimplePie::CONSTRUCT_TEXT,
        'iri' => SimplePie::CONSTRUCT_IRI,
        'maybe_html' => SimplePie::CONSTRUCT_MAYBE_HTML,
        default => throw new RuntimeException('Unknown construct: ' . $case['construct']),
    };
    $output = $san->sanitize((string) $case['input'], $type, (string) ($case['base'] ?? ''));
    $sanFixtures[] = [
        'id' => $case['id'],
        'output' => $output,
    ];
}
writeJson($fixturesDir . '/sanitize.json', ['provenance' => provenance(), 'cases' => $sanFixtures]);

// 5. Discovery & Content-Type Sniffer
$discCases = json_decode(file_get_contents($casesDir . '/discovery.json'), true, 512, JSON_THROW_ON_ERROR);
$discFixtures = [];
foreach ($discCases['cases'] as $case) {
    $kind = $case['kind'];
    if ($kind === 'sniffer') {
        $headers = $case['headers'] ?? [];
        $body = isset($case['body_base64']) ? base64_decode($case['body_base64'], true) : (string) ($case['body'] ?? '');
        $resp = new RawTextResponse($body, (string) ($case['url'] ?? 'https://example.com/resource'));
        foreach ($headers as $hName => $hValue) {
            $resp = $resp->with_header((string) $hName, $hValue);
        }
        $sniffer = new Sniffer($resp);
        $discFixtures[] = [
            'id' => $case['id'],
            'kind' => 'sniffer',
            'sniffed_type' => $sniffer->get_type(),
        ];
    } elseif ($kind === 'html_links') {
        $html = (string) $case['html'];
        $baseUrl = (string) $case['url'];
        $dom = new DOMDocument();
        set_error_handler([Misc::class, 'silence_errors']);
        $dom->loadHTML($html);
        restore_error_handler();

        // Use Locator's exact get_base / get_links / get_rel_link logic via a dummy File subclass
        $file = new class($baseUrl, $html) extends \SimplePie\File {
            public function __construct(string $url, string $body)
            {
                $this->url = $url;
                $this->permanent_url = $url;
                $this->body = $body;
                $this->headers = ['content-type' => 'text/html'];
                $this->status_code = 200;
                $this->success = true;
                $this->method = SimplePie::FILE_SOURCE_REMOTE;
            }
        };
        $locator = new \SimplePie\Locator($file);
        $locator->set_registry(new Registry());
        $locator->get_base();
        $locator->get_links();

        // Collect autodiscovery candidate hrefs using the exact same DOM rules as Locator::search_elements_by_tag
        $candidates = [];
        $seen = [];
        foreach (['link', 'a', 'area'] as $tagName) {
            foreach ($dom->getElementsByTagName($tagName) as $node) {
                if ($node->hasAttribute('href') && $node->hasAttribute('rel')) {
                    $rel = array_unique(Misc::space_separated_tokens(strtolower($node->getAttribute('rel'))));
                    $line = $node->getLineNo();
                    $baseToUse = ($locator->base_location < $line) ? $locator->base : $locator->http_base;
                    $href = Misc::absolutize_url(trim($node->getAttribute('href')), $baseToUse);
                    if ($href === false) {
                        continue;
                    }
                    $isFeedRel = in_array('feed', $rel, true);
                    $isAltFeed = in_array('alternate', $rel, true)
                        && !in_array('stylesheet', $rel, true)
                        && $node->hasAttribute('type')
                        && in_array(strtolower(Misc::parse_mime($node->getAttribute('type'))), ['text/html', 'application/rss+xml', 'application/atom+xml'], true);
                    if ((!in_array($href, $seen, true) && $isFeedRel) || ($isAltFeed && !in_array($href, $candidates, true))) {
                        $candidates[] = $href;
                    }
                    $seen[] = $href;
                }
            }
        }

        $relChecks = [];
        foreach ($case['rel_links'] ?? [] as $relName) {
            $relChecks[$relName] = $locator->get_rel_link($relName);
        }

        $discFixtures[] = [
            'id' => $case['id'],
            'kind' => 'html_links',
            'base' => $locator->base,
            'autodiscovery_candidates' => array_values(array_unique($candidates)),
            'local_links' => array_values($locator->local),
            'remote_links' => array_values($locator->elsewhere),
            'rel_links' => $relChecks,
        ];
    }
}
writeJson($fixturesDir . '/discovery.json', ['provenance' => provenance(), 'cases' => $discFixtures]);

// 6. IRI absolutization
$iriCases = json_decode(file_get_contents($casesDir . '/iri.json'), true, 512, JSON_THROW_ON_ERROR);
$iriFixtures = [];
foreach ($iriCases['cases'] as $case) {
    $res = IRI::absolutize($case['base'], $case['relative']);
    $iriFixtures[] = [
        'id' => $case['id'],
        'base' => $case['base'],
        'relative' => $case['relative'],
        'result' => $res === false ? null : $res->get_iri(),
    ];
}
writeJson($fixturesDir . '/iri.json', ['provenance' => provenance(), 'cases' => $iriFixtures]);

$total = count($feedFixtures) + count($encFixtures) + count($dateFixtures) + count($sanFixtures) + count($discFixtures) + count($iriFixtures);
echo "Generated {$total} fixtures across 6 files.\n";
