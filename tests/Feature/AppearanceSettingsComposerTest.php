<?php

namespace Bangsamu\Sso\Tests\Feature;

use Bangsamu\Sso\Tests\TestCase;
use Illuminate\Cache\Events\CacheHit;
use Illuminate\Cache\Events\CacheMissed;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

/**
 * View composer `$settings` (setting tampilan di dashboard_settings): composer jalan untuk setiap view, jadi
 * cache-nya dibaca sekali per request/job, bukan sekali per view (cache store database = satu query per baca).
 */
class AppearanceSettingsComposerTest extends TestCase
{
    public function test_setting_tampilan_dibaca_dari_cache_sekali_per_request(): void
    {
        DB::table('dashboard_settings')->insert(['key' => 'app_name', 'value' => 'DMS Uji', 'group' => 'appearance']);

        $cacheReads = 0;
        Event::listen([CacheHit::class, CacheMissed::class], function (CacheHit|CacheMissed $event) use (&$cacheReads): void {
            if ($event->key === 'appearance_settings_array') {
                $cacheReads++;
            }
        });

        // Request pertama mengisi cache
        $this->renderSettingsView();
        $this->app->forgetScopedInstances();
        $cacheReads = 0;

        // Request berikutnya: banyak view, cache dibaca sekali
        foreach (range(1, 5) as $ignored) {
            $this->assertSame('DMS Uji', $this->renderSettingsView());
        }
        $this->assertSame(1, $cacheReads);

        // Perubahan cache terlihat di request sesudahnya (memo tidak bertahan antar request/job)
        Cache::put('appearance_settings_array', ['app_name' => 'DMS Baru'], 3600);
        $this->app->forgetScopedInstances();
        $this->assertSame('DMS Baru', $this->renderSettingsView());
    }

    private function renderSettingsView(): string
    {
        return trim(Blade::render('{{ $settings->get("app_name") }}'));
    }
}
